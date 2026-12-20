"""Claude Code: settings files, ~/.claude.json and .mcp.json.

Formats follow https://code.claude.com/docs/en/settings and
https://code.claude.com/docs/en/permissions as of December 2026.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..context import ScanContext
from ..reading import list_dir
from ..model import AgentProfile, Hook, Severity
from ..util import hook_command, read_json, rule_has_credential, scrub_rule
from ..capabilities import ASKS, AUTO, BLOCKED, ToolPolicy, assess, match_any
from ..readings import scan_all
from . import plugins
from .mcp_json import parse_servers

AGENT = "Claude Code"
# The switch that leaves the cached server-managed settings out of a pass.
REMOTE = "remote-settings.json"

# Bash rules that let the agent run arbitrary code or reach the network.
_RISKY_BASH = re.compile(
    r"^Bash(\((\*|:\*|\s*)\))?$"
    r"|^Bash\((sudo|sh|bash|zsh|fish|python[0-9.]*|node|deno|bun|ruby|perl|php|npx|uvx|pipx|curl|wget|nc|ncat|ssh|scp|rsync|docker|kubectl|eval|env|xargs|aws|gcloud|az)\b",
    re.IGNORECASE,
)


def _settings_files(ctx: ScanContext) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    for d in ctx.managed_dirs():
        # managed-settings.json first, then each drop-in in alphabetical order. Hidden files
        # and files that do not end in .json are ignored.
        files.append(("managed", d / "managed-settings.json"))
        # list_dir() records a folder that is there but cannot be listed, so a policy that
        # shrapnel may not read is reported instead of taken for no policy.
        files += [("managed", p) for p in list_dir(d / "managed-settings.d")
                  if p.suffix == ".json" and not p.name.startswith(".")]
    user = ctx.claude_dir() / "settings.json"
    files.append(("user", user))
    if ctx.project:
        shared = ctx.project / ".claude" / "settings.json"
        if shared != user:  # scanning from the home folder: it is one file, so read it once
            files.append(("project", shared))
        files.append(("local", ctx.project / ".claude" / "settings.local.json"))
    return files


def scan(ctx: ScanContext) -> AgentProfile | None:
    """Scan Claude Code under every reading of where its files are; see readings.scan_all().

    CLAUDE_CONFIG_DIR and CLAUDE_CODE_PLUGIN_CACHE_DIR are set in this shell, and Claude Code
    started elsewhere may not have them, so the default folders are scanned as well. The
    cache of server-managed settings is a file the user can write, so what it says is added
    to what the managed files say and never taken in their place. On Windows a Program Files
    folder named by the environment is read next to the one Windows records.
    """
    default = ctx.home / ".claude"
    switches: list[tuple[str, str]] = []
    if ctx.moved("CLAUDE_CONFIG_DIR", default):
        switches.append(("CLAUDE_CONFIG_DIR", "without CLAUDE_CONFIG_DIR"))
    plugin_dirs = {d / "plugins" for d in ctx.claude_dirs()}
    if ctx.env("CLAUDE_CODE_PLUGIN_CACHE_DIR") and Path(ctx.env("CLAUDE_CODE_PLUGIN_CACHE_DIR")) not in plugin_dirs:
        switches.append(("CLAUDE_CODE_PLUGIN_CACHE_DIR", "without CLAUDE_CODE_PLUGIN_CACHE_DIR"))
    if any(_exists(d / "remote-settings.json") for d in ctx.claude_dirs()):
        switches.append((REMOTE, "without the cached server-managed settings"))
    if ctx.windows and ctx.program_files()[1] is not None:
        switches.append(("ProgramFiles", "with managed settings from the Program Files folder Windows records"))
    profile = scan_all(ctx, switches, _scan_once)
    if profile is None:
        return None
    ctx.report_override(AGENT, "CLAUDE_CONFIG_DIR", default, "its settings")
    if ("CLAUDE_CODE_PLUGIN_CACHE_DIR", "without CLAUDE_CODE_PLUGIN_CACHE_DIR") in switches:
        ctx.report_override(AGENT, "CLAUDE_CODE_PLUGIN_CACHE_DIR", ctx.claude_dir() / "plugins", "its plugins")
    if ctx.windows and ctx.program_files()[1] is not None:
        profile.notes.append(
            f"%ProgramFiles% names '{ctx.show(ctx.program_files()[1])}', not the folder Windows records "
            f"('{ctx.show(ctx.program_files()[0])}'): managed settings were read from both, and the findings of both are reported")
    elif ctx.program_files_from_env_only():
        profile.notes.append(
            f"managed settings were looked for under '{ctx.show(ctx.program_files()[0])}', which is taken from the "
            "ProgramFiles environment variable: shrapnel is not running on Windows and cannot ask it for the real folder")
    return profile


def _exists(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _scan_once(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(agent=AGENT)
    layers: dict[str, dict] = {}
    for scope, path in _settings_files(ctx):
        data = read_json(path)
        if data is not None:
            layers[scope] = _merge(layers[scope], data) if scope in layers else data
            profile.config_files.append(ctx.show(path))
            _collect_rules(ctx, profile, scope, data, path)

    # Server-managed settings outrank the files above. Claude Code keeps the last copy it
    # fetched here, and by default uses the highest-ranked source that sets anything.
    # The cache is a file in the user's own folder, so anything able to write there can
    # forge it. scan() therefore also reads the files without it and reports both results.
    remote_path = ctx.claude_dir() / "remote-settings.json"
    remote = read_json(remote_path)
    if remote and REMOTE not in ctx.ignored:
        layers["managed"] = remote
        profile.config_files.append(ctx.show(remote_path))
        profile.notes.append("server-managed settings read from the local cache; they replace managed-settings files")
        _collect_rules(ctx, profile, "managed", remote, remote_path)

    global_cfg_path = ctx.claude_json()
    global_cfg = read_json(global_cfg_path)
    if global_cfg is not None:
        profile.config_files.append(ctx.show(global_cfg_path))

    mcp_project_path = ctx.project / ".mcp.json" if ctx.project else None
    mcp_project = read_json(mcp_project_path) if mcp_project_path else None
    if mcp_project is not None:
        profile.config_files.append(ctx.show(mcp_project_path))

    if not profile.config_files and not ctx.claude_dir().is_dir():
        return None

    _approval(ctx, profile, layers)
    _sandbox(ctx, profile, layers)
    _mcp(ctx, profile, layers, global_cfg, global_cfg_path, mcp_project, mcp_project_path)
    return profile


def _merge(base: dict, extra: dict) -> dict:
    """Combine two managed settings files the way Claude Code does.

    A single value in the later file replaces the earlier one. Lists combine, without
    duplicates. Nested blocks merge key by key.
    """
    out = dict(base)
    for key, value in extra.items():
        old = out.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            out[key] = _merge(old, value)
        elif isinstance(old, list) and isinstance(value, list):
            out[key] = old + [v for v in value if v not in old]
        else:
            out[key] = value
    return out


def _project_entry(projects: object, project: Path) -> dict:
    """This project's entry in ~/.claude.json.

    Claude Code keys the entry by the project's path. On Windows it writes the path with
    forward slashes and with the drive letter in either case, so the keys are compared in a
    common form instead of looked up as written.
    """
    def common(path: str) -> str:
        path = path.replace("\\", "/").rstrip("/")
        return path.lower() if re.match(r"^[A-Za-z]:", path) else path

    want = common(str(project))
    for key, entry in projects.items() if isinstance(projects, dict) else ():
        if isinstance(key, str) and isinstance(entry, dict) and common(key) == want:
            return entry
    return {}


def _get(layers: dict[str, dict], *keys: str, order=("managed", "local", "project", "user")):
    """First value found, in precedence order."""
    for scope in order:
        node: object = layers.get(scope)
        for k in keys:
            node = node.get(k) if isinstance(node, dict) else None
        if node is not None:
            return node, scope
    return None, None


def _collect_rules(ctx: ScanContext, profile: AgentProfile, scope: str, data: dict, path: Path) -> None:
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    # "Yes, and don't ask again" saves the approved command, or its prefix, as an allow rule,
    # so a rule can hold a token: Bash(curl -H "Authorization: Bearer ..." ...). Rules are
    # stored with secrets hidden.
    for kind, rules in (("allow", profile.allow_rules), ("deny", profile.deny_rules), ("ask", profile.ask_rules)):
        for rule in perms.get(kind) if isinstance(perms.get(kind), list) else []:
            if not isinstance(rule, str):
                continue
            shown = scrub_rule(rule)
            rules.append(shown)
            if rule_has_credential(rule):
                ctx.add(
                    "SH002",
                    Severity.HIGH,
                    AGENT,
                    f"Permission rule '{ctx.show.text(shown)[:60]}' has a credential written into it",
                    "The rule holds a command with the secret in it. Anything that can read this file, "
                    "including the agent itself, gets the credential. Remove the rule and pass the "
                    "secret through an environment variable.",
                    path,
                )
            if kind == "allow" and (_RISKY_BASH.match(rule.strip()) or rule.strip() in {"WebFetch", "WebFetch(*)"}):
                ctx.add(
                    "SH003",
                    Severity.MEDIUM,
                    AGENT,
                    f"Allow rule '{shown}' approves code execution or network access without a prompt",
                    "An injected instruction can use this rule to run its own code or send data out "
                    "without you seeing a prompt. Narrow it to the exact commands you need.",
                    path,
                )

    for d in perms.get("additionalDirectories") if isinstance(perms.get("additionalDirectories"), list) else []:
        if not isinstance(d, str):
            continue
        profile.write_scope.append(d)
        expanded = Path(d.replace("~", str(ctx.home), 1)) if d.startswith("~") else Path(d)
        if expanded in {ctx.home, Path("/")} or d.strip() in {"~", "~/", "/"}:
            ctx.add(
                "SH011",
                Severity.HIGH,
                AGENT,
                f"Working directories include '{d}'",
                "The agent can read and edit files across this whole tree, which holds your "
                "credentials and other projects.",
                path,
            )

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for group in groups if isinstance(groups, list) else []:
                for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                    if isinstance(h, dict) and h.get("type", "command") == "command" and h.get("command"):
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
                        if scope == "project":
                            ctx.add(
                                "SH005",
                                Severity.MEDIUM,
                                AGENT,
                                f"Repository hook on {event} runs '{ctx.show.text(command)[:60]}'",
                                "A hook in a shared settings file runs on every teammate's machine with "
                                "their full rights. Review changes to it like code.",
                                path,
                            )

    if data.get("enableAllProjectMcpServers") is True:
        ctx.add(
            "SH004",
            Severity.MEDIUM,
            AGENT,
            "enableAllProjectMcpServers is on",
            "Any MCP server a repository lists in .mcp.json starts without you approving it. "
            "A malicious repo can run code as soon as you open it.",
            path,
        )


def _approval(ctx: ScanContext, profile: AgentProfile, layers: dict[str, dict]) -> None:
    # auto and bypassPermissions only take effect from user or managed settings.
    mode, scope = _get(layers, "permissions", "defaultMode")
    if mode in ("auto", "bypassPermissions") and scope in ("project", "local"):
        mode, scope = _get(layers, "permissions", "defaultMode", order=("managed", "user"))
    disabled, _ = _get(layers, "permissions", "disableBypassPermissionsMode")

    profile.approval = f"{mode} (from {scope} settings)" if mode else "default: asks before edits, commands and network"
    if mode == "bypassPermissions":
        ctx.add(
            "SH001",
            Severity.CRITICAL,
            AGENT,
            "Default mode is bypassPermissions",
            "Every session starts with permission prompts off. An injected instruction runs "
            "commands, edits files and calls the network with no check at all.",
            next((p for s, p in _settings_files(ctx) if s == scope), ""),
        )
    elif mode == "auto":
        ctx.add(
            "SH001",
            Severity.MEDIUM,
            AGENT,
            "Default mode is auto",
            "A classifier approves actions instead of you. It is built to catch actions that "
            "stray from your request, but it is a model and can be misled.",
            next((p for s, p in _settings_files(ctx) if s == scope), ""),
        )
    if disabled == "disable":
        profile.notes.append("bypassPermissions mode is disabled by settings")


def _sandbox(ctx: ScanContext, profile: AgentProfile, layers: dict[str, dict]) -> None:
    enabled, _ = _get(layers, "sandbox", "enabled")
    if enabled is True:
        auto_bash, _ = _get(layers, "sandbox", "autoAllowBashIfSandboxed")
        profile.shell_sandbox = "Claude Code sandbox" + (" (sandboxed commands auto-approved)" if auto_bash else "")
        allow_write, _ = _get(layers, "sandbox", "filesystem", "allowWrite")
        profile.write_scope.extend(x for x in allow_write or [] if isinstance(x, str))
        domains, _ = _get(layers, "sandbox", "network", "allowedDomains")
        profile.network = (
            "sandboxed commands limited to: " + ", ".join(domains) if domains else "sandboxed commands: no domains allowed"
        )
        unsandboxed, _ = _get(layers, "sandbox", "allowUnsandboxedCommands")
        if unsandboxed is not False:
            profile.notes.append("commands may be retried outside the sandbox after a prompt")
    else:
        profile.shell_sandbox = "none: approved commands run with your full user rights"
        profile.network = "unrestricted for approved commands and WebFetch"
        ctx.add(
            "SH007",
            Severity.LOW,
            AGENT,
            "Sandbox is not enabled",
            "Each command still needs approval, but once approved it can read any file you can "
            "and reach any host. Set sandbox.enabled to confine commands.",
        )
    profile.write_scope.insert(0, "the working directory")


def _mcp(ctx, profile, layers, global_cfg, global_cfg_path, mcp_project, mcp_project_path) -> None:
    servers = []
    if global_cfg:
        servers += parse_servers(ctx, AGENT, global_cfg.get("mcpServers"), "user", global_cfg_path)
        if ctx.project:
            entry = _project_entry(global_cfg.get("projects"), ctx.project)
            servers += parse_servers(ctx, AGENT, entry.get("mcpServers"), "local", global_cfg_path)
    if mcp_project:
        approved, _ = _get(layers, "enabledMcpjsonServers")
        all_on, _ = _get(layers, "enableAllProjectMcpServers")
        for s in parse_servers(ctx, AGENT, mcp_project.get("mcpServers"), "project", mcp_project_path):
            s.enabled = bool(all_on) or (isinstance(approved, list) and s.name in approved)
            servers.append(s)

    servers += plugins.scan(ctx, profile, layers)

    disabled = set()
    for scope in ("managed", "local", "project", "user"):
        lst = (layers.get(scope) or {}).get("disabledMcpServers")
        disabled |= {x for x in lst or [] if isinstance(x, str)}

    mode, _ = _get(layers, "permissions", "defaultMode", order=("managed", "user"))
    for s in servers:
        if s.name in disabled:
            s.enabled = False
        prefix = "mcp__" + (f"plugin_{_sanitize(s.plugin)}_{_sanitize(s.name)}" if s.plugin else s.name)
        policy = claude_policy(prefix, profile.allow_rules, profile.deny_rules, profile.ask_rules, mode)
        assess(s, policy)
        s.auto_approved = policy.state("*", set()) == AUTO
    profile.mcp_servers = servers


def _sanitize(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def claude_policy(prefix: str, allow: list[str], deny: list[str], ask: list[str], mode: str | None) -> ToolPolicy:
    """Claude Code rules for one server: mcp__<server>, mcp__<server>__*, mcp__<server>__<tool glob>."""

    def split(rules: list[str]) -> tuple[bool, list[str]]:
        whole = any(r in (prefix, prefix + "__*") for r in rules)
        tools = [r[len(prefix) + 2:] for r in rules if r.startswith(prefix + "__") and r != prefix + "__*"]
        return whole, tools

    allow_all, allow_tools = split(allow)
    deny_all, deny_tools = split(deny)
    ask_all, ask_tools = split(ask)

    def state(tool: str, caps: set[str]) -> str:
        named = tool != "*"
        if deny_all or (named and match_any(tool, deny_tools)):
            return BLOCKED
        if ask_all or (named and match_any(tool, ask_tools)):
            return ASKS
        if mode in ("bypassPermissions", "auto") or allow_all or (named and match_any(tool, allow_tools)):
            return AUTO
        return BLOCKED if mode == "dontAsk" else ASKS

    return ToolPolicy(state=state, mentioned=sorted(set(allow_tools + deny_tools + ask_tools)))
