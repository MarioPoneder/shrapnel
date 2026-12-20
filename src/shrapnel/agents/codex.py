"""OpenAI Codex CLI: $CODEX_HOME/config.toml and project .codex/config.toml.

Keys follow the Codex configuration reference as of December 2026.
"""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..model import AgentProfile, Hook, McpServer, Severity
from ..util import read_json
from .claude_code import covers_home
from ..capabilities import ASKS, AUTO, BLOCKED, READ, ToolPolicy, assess, match_any
from . import codex_plugins
from ..util import (
    args_have_credential,
    bearer_in_header,
    command_line,
    hook_command,
    looks_like_inline_secret,
    plain_target,
    read_toml,
    scrub_url,
    url_has_credential,
)

from ..readings import WITHOUT_PROJECT, scan_all

AGENT = "Codex"


def _codex_home(ctx: ScanContext) -> Path:
    return ctx.location("CODEX_HOME") or ctx.home / ".codex"


def scan(ctx: ScanContext) -> AgentProfile | None:
    """Scan Codex. With CODEX_HOME set, ~/.codex is scanned as well; see readings.scan_all()."""
    default = ctx.home / ".codex"
    switches = [("CODEX_HOME", "without CODEX_HOME")] if ctx.moved("CODEX_HOME", default) else []
    if ctx.project is not None:
        # Codex loads a project's .codex folder only once the project is trusted, and the
        # user's own config applies everywhere else. A project file cannot lower what is
        # reported for the user's.
        switches.append(WITHOUT_PROJECT)
    profile = scan_all(ctx, switches, _scan_once)
    if profile is not None:
        ctx.report_override(AGENT, "CODEX_HOME", default, "its config")
    return profile


def _scan_once(ctx: ScanContext) -> AgentProfile | None:
    home = _codex_home(ctx)
    user_path = home / "config.toml"
    layers: list[tuple[str, Path, dict]] = []
    if (cfg := read_toml(user_path)) is not None:
        layers.append(("user", user_path, cfg))
    if ctx.project:
        proj_path = ctx.project / ".codex" / "config.toml"
        if proj_path != user_path and (cfg := read_toml(proj_path)) is not None:
            layers.append(("project", proj_path, cfg))
    if not layers and not home.is_dir():
        return None

    profile = AgentProfile(agent=AGENT, config_files=[ctx.show(p) for _, p, _ in layers])

    def get(key: str):
        for scope, path, cfg in reversed(layers):  # project overrides user
            if key in cfg:
                return cfg[key], path
        return None, None

    approval, approval_src = get("approval_policy")
    sandbox, sandbox_src = get("sandbox_mode")
    perms_name, perms_src = get("default_permissions")
    perms_name = perms_name if isinstance(perms_name, str) else None  # a name; anything else selects nothing
    sww, _ = get("sandbox_workspace_write")
    sww = sww if isinstance(sww, dict) else {}

    if isinstance(approval, dict):
        granular = approval.get("granular") if isinstance(approval.get("granular"), dict) else {}
        profile.approval = "granular: " + ", ".join(f"{k}={v}" for k, v in granular.items())
    else:
        profile.approval = str(approval) if approval else "default (on-request)"

    # "If sandbox_mode appears in any loaded config file ... Codex uses those older sandbox
    # settings instead of default_permissions." Which of the two a given Codex version obeys
    # cannot be told from the file, so when either one takes the sandbox away, that is what
    # is reported.
    named: dict = {}
    full = sandbox == "danger-full-access" or perms_name == ":danger-full-access"
    if full and sandbox and perms_name and (sandbox == "danger-full-access") != (perms_name == ":danger-full-access"):
        profile.shell_sandbox = f"sandbox_mode {sandbox} and permission profile {perms_name} disagree; the wider one is reported"
        profile.notes.append(
            "sandbox_mode and default_permissions are both set and only one of them is danger-full-access. Codex "
            "documents that sandbox_mode wins; shrapnel reports the one without a sandbox, in case this Codex does not")
    elif sandbox:
        profile.shell_sandbox = str(sandbox)
        if perms_name:
            profile.notes.append(f"default_permissions = {perms_name} is not used: sandbox_mode is set and wins")
    elif perms_name:
        profile.shell_sandbox = f"permission profile {perms_name}"
        table, _ = get("permissions")
        named = table.get(perms_name) if isinstance(table, dict) and isinstance(table.get(perms_name), dict) else {}
    else:
        profile.shell_sandbox = "default (read-only until the folder is trusted)"

    if full:
        profile.shell_sandbox += ": no sandbox, commands run with your full user rights"
        profile.network = "unrestricted"
        profile.write_scope = ["anywhere you can write"]
    else:
        if named:  # [permissions.<name>.filesystem] maps a path to read, write or deny
            files = named.get("filesystem") if isinstance(named.get("filesystem"), dict) else {}
            roots = [str(k) for k, v in files.items() if v == "write"]
            network = named.get("network") if isinstance(named.get("network"), dict) else {}
            net = network.get("enabled") is True
        else:
            listed = sww.get("writable_roots") if isinstance(sww.get("writable_roots"), list) else []
            roots = [str(r) for r in listed] if sandbox != "read-only" else []
            net = sww.get("network_access") if sandbox != "read-only" else False
        profile.write_scope = ["the workspace"] + roots
        for root in roots:
            if root == ":root" or covers_home(ctx, root):
                ctx.add(
                    "SH011",
                    Severity.HIGH,
                    AGENT,
                    f"Sandboxed commands may write to '{root}'",
                    "This writable root takes in your home folder, so the sandbox no longer keeps "
                    "commands away from your credentials and other projects.",
                    sandbox_src or perms_src or "",
                )
        profile.network = "allowed from the sandbox" if net else "blocked in the sandbox"
        if net:
            ctx.add(
                "SH008",
                Severity.LOW,
                AGENT,
                "Network access is on inside the workspace sandbox",
                "Commands the agent runs can send data to any host. Leave network_access off, or "
                "use a permission profile with a domain allowlist.",
                sandbox_src or approval_src or "",
            )

    never = approval == "never"
    if never and full:
        ctx.add(
            "SH001",
            Severity.CRITICAL,
            AGENT,
            "approval_policy is never and there is no sandbox",
            "Codex runs any command with your full rights and never asks. This is the widest "
            "blast radius an agent can have.",
            approval_src,
        )
    elif full:
        ctx.add(
            "SH007",
            Severity.HIGH,
            AGENT,
            "Sandbox is off (danger-full-access)",
            "Approved commands can read every file you can and reach any host.",
            (sandbox_src if sandbox == "danger-full-access" else perms_src) or sandbox_src or perms_src,
        )
    elif never:
        ctx.add(
            "SH001",
            Severity.MEDIUM,
            AGENT,
            "approval_policy is never",
            "Codex never asks. The sandbox still limits writes and network, so its settings "
            "are now the only line of defence.",
            approval_src,
        )

    inherit = None
    for _, _, cfg in layers:
        sep = cfg.get("shell_environment_policy")
        if isinstance(sep, dict) and "inherit" in sep:
            inherit = sep["inherit"]
    profile.notes.append(f"shell environment inherit: {inherit or 'all (default)'}")

    # Hooks come from [hooks] in each config.toml and from a hooks.json beside it. A hook in
    # the project's .codex folder was written by the repository and runs once it is trusted.
    hook_sources = [(scope, path, cfg) for scope, path, cfg in layers]
    for scope, folder in [("user", home)] + ([("project", ctx.project / ".codex")] if ctx.project and ctx.project / ".codex" != home else []):
        data = read_json(folder / "hooks.json")
        if data is not None:
            profile.config_files.append(ctx.show(folder / "hooks.json"))
            hook_sources.append((scope, folder / "hooks.json", data))
    for scope, path, cfg in hook_sources:
        seen = len(profile.hooks)
        _hooks(ctx, profile, cfg, path)
        for hook in profile.hooks[seen:] if scope == "project" else ():
            ctx.add(
                "SH005",
                Severity.MEDIUM,
                AGENT,
                f"Repository hook on {hook.event} runs '{ctx.show.text(hook.command)[:60]}'",
                "A hook in the repository's .codex folder runs on every teammate's machine with their "
                "full rights once they trust the project. Review changes to it like code.",
                path,
            )
    for scope, path, cfg in layers:
        _mcp(ctx, profile, cfg, scope, path, never, full)

    # Before Codex 0.134.0 a top-level `profile` key applied [profiles.<name>] over these settings.
    selected, _ = get("profile")
    profiles, _ = get("profiles")
    overlay = profiles.get(selected) if isinstance(selected, str) and isinstance(profiles, dict) else None
    if isinstance(overlay, dict):
        # Only the documented values are repeated; anything else in their place is not echoed.
        documented = {"approval_policy": ("untrusted", "on-failure", "on-request", "never"),
                      "sandbox_mode": ("read-only", "workspace-write", "danger-full-access")}
        changed = ", ".join(f"{k} = {overlay[k]}" for k, values in documented.items()
                            if isinstance(overlay.get(k), str) and overlay[k] in values)
        if changed:
            profile.notes.append(f"profile '{selected}' sets {changed}; Codex before 0.134.0 applied it, later versions ignore it")
    codex_plugins.scan(ctx, profile, home, layers, never, full)
    return profile


def _hooks(ctx: ScanContext, profile: AgentProfile, cfg: dict, path: Path) -> None:
    hooks = cfg.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(h, dict) and h.get("command"):
                    command, has_credential = hook_command(h["command"])
                    profile.hooks.append(Hook(AGENT, str(event), command, ctx.show(path)))
                    if has_credential:
                        ctx.add(
                            "SH002",
                            Severity.HIGH,
                            AGENT,
                            f"Hook on {event} has a credential written into its command",
                            "Anything that can read this file, including the agent itself, gets the "
                            "credential. Read it from an environment variable in the hook instead.",
                            path,
                        )


def _env_var_names(env_vars: object) -> set[str]:
    names: set[str] = set()
    for item in env_vars if isinstance(env_vars, list) else []:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            names.add(item["name"])
    return names


def codex_policy(spec: dict, approval_never: bool, full_access: bool) -> ToolPolicy:
    """enabled_tools / disabled_tools, default_tools_approval_mode and tools.<name>.approval_mode.

    Semantics follow the openai/codex source (codex-rs, December 2026):
      approve  never asks.
      prompt   always asks.
      writes   asks unless the server marks the tool read-only.
      auto     the default. Asks unless the server marks the tool read-only, or marks it
               neither destructive nor open-world.
    On top of that, approval_policy = never with no sandbox (danger-full-access) approves every
    call, and approval_policy = never with a sandbox refuses every call that would need approval.

    shrapnel cannot see the server's annotations, so it treats a tool as read-only when the
    catalogue or its name says it only reads. A server that labels a sending tool read-only
    would get past auto and writes; that is a known limit.
    """
    enabled = [t for t in spec.get("enabled_tools") or [] if isinstance(t, str)] if isinstance(spec.get("enabled_tools"), list) else None
    disabled = [t for t in spec.get("disabled_tools") or [] if isinstance(t, str)] if isinstance(spec.get("disabled_tools"), list) else []
    tools = spec.get("tools") if isinstance(spec.get("tools"), dict) else {}
    default_mode = spec.get("default_tools_approval_mode")

    def state(tool: str, caps: set[str]) -> str:
        named = tool != "*"
        if named and (match_any(tool, disabled) or (enabled is not None and not match_any(tool, enabled))):
            return BLOCKED
        t = tools.get(tool) if named else None
        mode = (t.get("approval_mode") if isinstance(t, dict) else None) or default_mode or "auto"
        if mode == "approve" or (approval_never and full_access):
            return AUTO
        read_only = bool(caps) and caps <= {READ}
        needs_approval = mode == "prompt" or not read_only
        if not needs_approval:
            return AUTO
        return BLOCKED if approval_never else ASKS

    mentioned = sorted(set((enabled or []) + disabled + [k for k in tools if isinstance(k, str)]))
    return ToolPolicy(state=state, mentioned=mentioned, allowlist_only=enabled is not None)


def codex_server(
    ctx: ScanContext,
    profile: AgentProfile,
    name: str,
    spec: dict,
    scope: str,
    path: Path,
    approval_never: bool,
    full_access: bool,
) -> McpServer:
    """Build and assess one server from a config.toml table or a plugin's .mcp.json entry."""
    url = spec.get("url")
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    headers = {}
    for key in ("http_headers", "headers"):
        if isinstance(spec.get(key), dict):
            headers.update(spec[key])
    inline = sorted(k for k, v in env.items() if looks_like_inline_secret(k, v))
    inline += sorted(f"header:{k}" for k, v in headers.items() if looks_like_inline_secret(k, v) or bearer_in_header(v))
    if isinstance(url, str) and url_has_credential(url):
        inline.append("url")
    if not isinstance(url, str) and args_have_credential(spec.get("command"), spec.get("args")):
        inline.append("args")
    oauth = spec.get("oauth") if isinstance(spec.get("oauth"), dict) else {}
    if looks_like_inline_secret("client_secret", oauth.get("client_secret")):
        inline.append("oauth.client_secret")

    policy = codex_policy(spec, approval_never, full_access)
    server = McpServer(
        agent=AGENT,
        name=str(name),
        scope=scope,
        source=ctx.show(path),
        transport="http" if isinstance(url, str) else "stdio",
        target=scrub_url(url) if isinstance(url, str) else command_line(spec.get("command"), spec.get("args")),
        env_keys=sorted(set(env.keys()) | _env_var_names(spec.get("env_vars"))),
        inline_secret_keys=inline,
        enabled=spec.get("enabled", True) is not False,
    )
    assess(server, policy, plain_target(url, spec.get("command"), spec.get("args")))
    server.auto_approved = policy.state("*", set()) == AUTO
    profile.mcp_servers.append(server)
    if inline:
        ctx.add(
            "SH002",
            Severity.HIGH,
            AGENT,
            f"MCP server '{name}' has a credential written into its config",
            f"Keys holding literal values: {', '.join(inline)}. Use bearer_token_env_var or env_vars instead.",
            path,
        )
    return server


def _mcp(ctx: ScanContext, profile: AgentProfile, cfg: dict, scope: str, path: Path, never: bool, full: bool) -> None:
    servers = cfg.get("mcp_servers")
    if not isinstance(servers, dict):
        return
    for name, spec in servers.items():
        if isinstance(spec, dict):
            codex_server(ctx, profile, str(name), spec, scope, path, never, full)
