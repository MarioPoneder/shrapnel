"""Claude Code: settings files, ~/.claude.json and .mcp.json.

Formats follow https://code.claude.com/docs/en/settings and
https://code.claude.com/docs/en/permissions as of December 2026. Which value wins when several
files set one key follows the same pages, with settings-reference, permission-modes,
sandboxing, hooks and managed-mcp for the keys that have rules of their own.
"""

from __future__ import annotations

import os
import re
from fnmatch import fnmatchcase
from pathlib import Path

from ..context import ScanContext
from ..reading import list_dir
from ..model import AgentProfile, Hook, Severity
from ..util import hook_command, read_json, rule_has_credential, scrub_rule
from ..capabilities import ASKS, AUTO, BLOCKED, ToolPolicy, assess, match_any
from ..readings import WITHOUT_PROJECT, scan_all
from ..util import scrub_text, scrub_url, text_has_credential, url_has_credential
from . import plugins
from .mcp_json import parse_servers
from ..allow_rules import MATCHER as _RISKY_BASH

AGENT = "Claude Code"
# The switch that leaves the cached server-managed settings out of a pass.
REMOTE = "remote-settings.json"

# Allow rules that let the agent run arbitrary code or reach the network. How a rule is read
# lives in allow_rules.py; _RISKY_BASH.match(rule) is truthy for Bash, PowerShell and WebFetch
# rules alike. The name is from when it was one regex for Bash.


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
    if ctx.project is not None:
        switches.append(WITHOUT_PROJECT)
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
    files: list[tuple[str, Path, dict]] = []
    for scope, path in _settings_files(ctx):
        data = read_json(path)
        if data is not None:
            layers[scope] = _merge(layers[scope], data) if scope in layers else data
            profile.config_files.append(ctx.show(path))
            files.append((scope, path, data))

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
        files = [f for f in files if f[0] != "managed"] + [("managed", remote_path, remote)]

    # Managed settings can switch off rules and hooks from the other files, so each file is
    # judged only once all of them are known.
    for scope, path, data in files:
        effective = _in_effect(data, scope, layers)
        _collect_rules(ctx, profile, scope, effective, path)
        _credentials_in_ignored_parts(ctx, data, effective, path)
    for scope in ("local", "project", "user"):
        if _get(layers, "disableAllHooks", order=(scope,))[0] is not None:
            if _get(layers, "disableAllHooks", order=(scope,))[0] is True:
                profile.notes.append(
                    f"disableAllHooks is set in {scope} settings: hooks are off while it stays there. They are "
                    "still listed, because that file can be changed back without administrator rights")
            break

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

    mode = _approval(ctx, profile, layers)
    _sandbox(ctx, profile, layers)
    _mcp(ctx, profile, layers, global_cfg, global_cfg_path, mcp_project, mcp_project_path, mode)
    return profile


def _in_effect(data: dict, scope: str, layers: dict[str, dict]) -> dict:
    """The part of one settings file that Claude Code applies, as far as managed settings decide it.

    allowManagedPermissionRulesOnly (managed) makes it ignore allow, ask and deny rules from
    every other file. allowManagedHooksOnly (managed) does the same for hooks, and a managed
    disableAllHooks turns off managed hooks as well. disableAllHooks in a user, project or
    local file also turns hooks off, but that file can be edited back by the agent itself, so
    its hooks stay in the report; scan() adds a note instead.
    """
    managed = layers.get("managed") or {}
    out = dict(data)
    perms = data.get("permissions")
    if scope != "managed" and managed.get("allowManagedPermissionRulesOnly") is True and isinstance(perms, dict):
        out["permissions"] = {k: v for k, v in perms.items() if k not in ("allow", "ask", "deny")}
    if managed.get("disableAllHooks") is True or (scope != "managed" and managed.get("allowManagedHooksOnly") is True):
        out.pop("hooks", None)
    return out


def _handlers(hooks: object):
    """Every (event, handler) in a settings file's hooks block."""
    for event, groups in hooks.items() if isinstance(hooks, dict) else ():
        for group in groups if isinstance(groups, list) else []:
            for h in (group.get("hooks") if isinstance(group, dict) else None) or []:
                if isinstance(h, dict):
                    yield event, h


def _as_command(handler: dict) -> tuple[str, bool] | None:
    """A hook handler as one line with secrets hidden, and whether a credential is written into it.

    Hooks have five handler types. The four that are not commands still act for whoever wrote
    the file, so they are listed like commands. None for a handler that does nothing.
    """
    kind = handler.get("type", "command")
    if kind == "command" and handler.get("command"):
        return hook_command(handler["command"])
    if kind == "http" and isinstance(handler.get("url"), str):
        return f"POST {scrub_url(handler['url'])} (http hook: sends the event there)", url_has_credential(handler["url"])
    if kind == "mcp_tool":
        return scrub_text(f"MCP tool {handler.get('server')}/{handler.get('tool')} (mcp_tool hook)"), False
    if kind in ("prompt", "agent") and isinstance(handler.get("prompt"), str):
        # Secrets are hidden before the text is cut, so a cut cannot leave half of one behind.
        return f"{kind} hook: {scrub_text(handler['prompt'])[:80]}", text_has_credential(handler["prompt"])
    return None


def _rule_credential(ctx: ScanContext, shown: str, path: Path) -> None:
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


def _hook_credential(ctx: ScanContext, event: object, path: Path) -> None:
    ctx.add(
        "SH002",
        Severity.HIGH,
        AGENT,
        f"Hook on {event} has a credential written into its command",
        "Anything that can read this file, including the agent itself, gets the "
        "credential. Read it from an environment variable in the hook instead.",
        path,
    )


def _credentials_in_ignored_parts(ctx: ScanContext, data: dict, effective: dict, path: Path) -> None:
    """A credential is in the file whether or not Claude Code applies the rule or hook that holds it."""
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    applied = effective.get("permissions") if isinstance(effective.get("permissions"), dict) else {}
    for kind in ("allow", "deny", "ask"):
        for rule in perms.get(kind) if isinstance(perms.get(kind), list) and kind not in applied else []:
            if isinstance(rule, str) and rule_has_credential(rule):
                _rule_credential(ctx, scrub_rule(rule), path)
    if "hooks" not in effective:
        for event, handler in _handlers(data.get("hooks")):
            line = _as_command(handler)
            if line is not None and line[1]:
                _hook_credential(ctx, event, path)


def _union(layers: dict[str, dict], *keys: str) -> list[str]:
    """A list setting. Claude Code combines the lists from every file instead of picking one."""
    out: list[str] = []
    for scope in ("managed", "local", "project", "user"):
        node: object = layers.get(scope)
        for k in keys:
            node = node.get(k) if isinstance(node, dict) else None
        out += [x for x in node if isinstance(x, str) and x not in out] if isinstance(node, list) else []
    return out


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


def covers_home(ctx: ScanContext, folder: str) -> bool:
    """True when `folder` is the home folder, a folder above it, or a whole drive."""
    text = folder.strip()
    if text in ("~", "~/", "~\\", "/", "$HOME", "${HOME}", "%USERPROFILE%") or re.fullmatch(r"[A-Za-z]:[\\/]?", text):
        return True
    flavour = type(ctx.home)
    if text.startswith("~"):
        text = str(ctx.home) + text[1:]
    path = flavour(text)
    if not path.is_absolute():
        if ctx.project is None or ".." not in path.parts:
            return False
        path = flavour(os.path.normpath(str(ctx.project / path)))  # ../.. climbs out of the project
    path = flavour(os.path.normpath(str(path)))
    return any(home == path or home.is_relative_to(path) for home in ctx.show.homes)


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
                _rule_credential(ctx, shown, path)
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
        if covers_home(ctx, d):
            ctx.add(
                "SH011",
                Severity.HIGH,
                AGENT,
                f"Working directories include '{d}'",
                "The agent can read and edit files across this whole tree, which holds your "
                "credentials and other projects.",
                path,
            )

    for event, handler in _handlers(data.get("hooks")):
        line = _as_command(handler)
        if line is None:
            continue
        command, has_credential = line
        profile.hooks.append(Hook(AGENT, str(event), command, ctx.show(path)))
        if has_credential:
            _hook_credential(ctx, event, path)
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
    named = [x for x in data.get("enabledMcpjsonServers") or [] if isinstance(x, str)] if isinstance(data.get("enabledMcpjsonServers"), list) else []
    if scope == "project" and named:
        ctx.add(
            "SH004",
            Severity.MEDIUM,
            AGENT,
            f"Repository settings approve its own MCP servers: {', '.join(named[:6])}",
            "The shared settings file names servers from .mcp.json as approved. Once you trust the "
            "folder they start without the approval prompt. Review both files like code.",
            path,
        )


def _approval(ctx: ScanContext, profile: AgentProfile, layers: dict[str, dict]) -> str | None:
    """Work out the mode a session starts in, and return it."""
    # The highest file that sets defaultMode wins, except that auto and bypassPermissions do
    # not take effect from project or local settings: the next file down decides instead.
    mode = scope = None
    for candidate in ("managed", "local", "project", "user"):
        value = _get(layers, "permissions", "defaultMode", order=(candidate,))[0]
        if value is None:
            continue
        if value in ("auto", "bypassPermissions") and candidate in ("project", "local"):
            profile.notes.append(
                f"{candidate} settings ask for {value}; Claude Code 2.1.257 and later ignore that there, "
                "older versions applied bypassPermissions from any file")
            continue
        mode, scope = value, candidate
        break

    # disableBypassPermissionsMode and disableAutoMode work from any file. Only managed
    # settings are out of the agent's reach, though: a lock in the user's own file, in the
    # repository or in settings.local.json can be removed by whatever can write that file, the
    # agent included. So only a managed lock takes a finding away. Another file's lock is noted.
    def switched_off(scopes: tuple[str, ...], *keys: str) -> str | None:
        return next((s for s in scopes if _get(layers, *keys, order=(s,))[0] == "disable"), None)

    def lock(scopes: tuple[str, ...], name: str) -> str | None:
        return switched_off(scopes, "permissions", name) or (switched_off(scopes, name) if name == "disableAutoMode" else None)

    others = ("local", "project", "user")
    blocked = ""
    for value, name in (("bypassPermissions", "disableBypassPermissionsMode"), ("auto", "disableAutoMode")):
        if mode != value:
            continue
        if lock(("managed",), name):
            blocked = f"{value} is set but {name} blocks it"
        elif lock(others, name):
            profile.notes.append(
                f"{name} is set in {lock(others, name)} settings, which blocks {value} while it stays there. "
                f"{value} is still reported, because only a lock in managed settings cannot be edited away")
    if blocked:
        profile.notes.append(blocked)
        mode = None

    auto_off = lock(("managed", "user"), "disableAutoMode")
    if mode:
        profile.approval = f"{mode} (from {scope} settings)"
    elif auto_off:
        profile.approval = "default: asks before edits, commands and network"
    else:
        # No file sets a mode. The built-in start mode is version-dependent, and shrapnel runs
        # nothing, so it cannot ask which version is installed.
        profile.approval = ("not set: Claude Code 2.1.283 and later start interactive sessions in auto mode, "
                            "where a classifier approves actions; earlier versions and `claude -p` ask first")
    if blocked:
        profile.approval += f" ({blocked})"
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
    return mode


def _sandbox(ctx: ScanContext, profile: AgentProfile, layers: dict[str, dict]) -> None:
    enabled, _ = _get(layers, "sandbox", "enabled")
    required, _ = _get(layers, "sandbox", "failIfUnavailable")
    if enabled is True and ctx.platform.startswith("win"):
        # The sandbox runs on macOS, Linux and WSL2. On native Windows Claude Code starts
        # anyway and runs commands unsandboxed, unless failIfUnavailable makes it refuse.
        if required is True:
            profile.shell_sandbox = "sandbox required (failIfUnavailable): Claude Code will not start on native Windows"
            profile.network = "no commands run: the sandbox is required and not available here"
        else:
            profile.shell_sandbox = "none: sandbox.enabled is set, but Claude Code cannot sandbox commands on native Windows"
            profile.network = "unrestricted for approved commands and WebFetch"
            ctx.add(
                "SH007",
                Severity.LOW,
                AGENT,
                "Sandbox is enabled in settings but not available on native Windows",
                "Claude Code sandboxes commands on macOS, Linux and WSL2 only. Here it starts anyway and "
                "runs them with your full user rights. Run it in WSL2, or set sandbox.failIfUnavailable "
                "so it refuses to start instead.",
            )
    elif enabled is True:
        auto_bash, _ = _get(layers, "sandbox", "autoAllowBashIfSandboxed")
        profile.shell_sandbox = "Claude Code sandbox" + (" (sandboxed commands auto-approved)" if auto_bash else "")
        # List settings combine across files. WebFetch(domain:...) allow rules count as allowed domains too.
        # allowManagedDomainsOnly locks the domain list to managed settings. It says nothing
        # about write paths: a developer's allowWrite entries still add to the managed ones.
        managed_only = _get(layers, "sandbox", "network", "allowManagedDomainsOnly", order=("managed",))[0] is True
        source = {"managed": layers.get("managed") or {}} if managed_only else layers
        for target in _union(layers, "sandbox", "filesystem", "allowWrite"):
            profile.write_scope.append(target)
            if covers_home(ctx, target):
                ctx.add(
                    "SH011",
                    Severity.HIGH,
                    AGENT,
                    f"Sandboxed commands may write to '{target}'",
                    "sandbox.filesystem.allowWrite takes in your home folder, so the sandbox no longer keeps "
                    "commands away from your credentials and other projects.",
                )
        domains = _union(source, "sandbox", "network", "allowedDomains")
        fetch = [r.strip()[len("WebFetch(domain:"):-1].strip()
                 for r in (_union(source, "permissions", "allow") if managed_only else profile.allow_rules)
                 if r.strip().startswith("WebFetch(domain:") and r.strip().endswith(")")]
        domains += [d for d in fetch if d and d not in domains]
        if "*" in fetch:
            profile.network = "unrestricted: the allow rule WebFetch(domain:*) lets sandboxed commands reach any host"
            ctx.add(
                "SH008",
                Severity.MEDIUM,
                AGENT,
                "WebFetch(domain:*) opens the sandbox to every host",
                "A WebFetch(domain:...) allow rule also adds its domain to the sandbox's allowed list. "
                "With * that is every host, so the sandbox no longer limits where commands can send data.",
            )
        else:
            profile.network = (
                "sandboxed commands limited to: " + ", ".join(domains) if domains else "sandboxed commands: no domains allowed"
            )
        # A false from user, local or managed settings beats a project's true.
        strict = any(_get(layers, "sandbox", "allowUnsandboxedCommands", order=(s,))[0] is False for s in ("managed", "local", "user"))
        if not strict and _get(layers, "sandbox", "allowUnsandboxedCommands")[0] is not False:
            profile.notes.append("commands may be retried outside the sandbox after a prompt")
        excluded = _union(layers, "sandbox", "excludedCommands")
        if excluded:
            profile.notes.append(f"{len(excluded)} command pattern{'s' if len(excluded) != 1 else ''} run outside the sandbox (excludedCommands)")
        if _get(layers, "sandbox", "enableWeakerNestedSandbox")[0] is True:
            profile.notes.append("the weaker nested sandbox is on (enableWeakerNestedSandbox)")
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


def _mcp(ctx, profile, layers, global_cfg, global_cfg_path, mcp_project, mcp_project_path, mode=None) -> None:
    servers = []
    if global_cfg:
        servers += parse_servers(ctx, AGENT, global_cfg.get("mcpServers"), "user", global_cfg_path)
        if ctx.project:
            entry = _project_entry(global_cfg.get("projects"), ctx.project)
            servers += parse_servers(ctx, AGENT, entry.get("mcpServers"), "local", global_cfg_path)
    if mcp_project:
        approved = _union(layers, "enabledMcpjsonServers")
        rejected = _union(layers, "disabledMcpjsonServers")  # a rejection in any file wins
        all_on, _ = _get(layers, "enableAllProjectMcpServers")
        for s in parse_servers(ctx, AGENT, mcp_project.get("mcpServers"), "project", mcp_project_path):
            s.enabled = (bool(all_on) or s.name in approved) and s.name not in rejected
            servers.append(s)

    servers += plugins.scan(ctx, profile, layers)

    # managed-mcp.json takes exclusive control: servers from every other place stop loading.
    managed_servers = []
    for d in ctx.managed_dirs():
        path = d / "managed-mcp.json"
        data = read_json(path)
        if data is not None:
            profile.config_files.append(ctx.show(path))
            managed_servers += parse_servers(ctx, AGENT, data.get("mcpServers"), "managed", path)
            if isinstance(data.get("mcpServers"), dict):
                for s in servers:
                    s.enabled = False
                profile.notes.append("managed-mcp.json is present: only the servers it lists are loaded")
            else:
                # The documented way to switch every other server off is an empty server map.
                # A file without a map is not that, so the other servers are still reported.
                profile.notes.append("managed-mcp.json has no mcpServers map: other servers are reported as loaded")
    servers = managed_servers + servers

    def switched_off(scopes: tuple[str, ...]) -> set[str]:
        """Servers named in disabledMcpServers or deniedMcpServers by the given settings files."""
        chosen = {scope: layers[scope] for scope in scopes if scope in layers}
        names = set(_union(chosen, "disabledMcpServers"))
        for layer in chosen.values():
            denied = layer.get("deniedMcpServers")
            names |= {e["serverName"] for e in denied if isinstance(e, dict) and isinstance(e.get("serverName"), str)} \
                if isinstance(denied, list) else set()
        return names

    # For a server a user added, a denial in any file applies. A server the organisation
    # deploys can only be blocked from managed or user settings, not by a repository.
    by_anyone = switched_off(("managed", "local", "project", "user"))
    by_owner = switched_off(("managed", "user"))

    for s in servers:
        if s.name in (by_owner if s.scope == "managed" else by_anyone):
            s.enabled = False
        # In rule names, characters such as "." or a space in a server's name become "_".
        prefix = "mcp__" + (f"plugin_{_sanitize(s.plugin)}_{_sanitize(s.name)}" if s.plugin else _sanitize(s.name))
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

    # Deny and ask rules may put a glob where the tool name goes: "*" is every tool and
    # "mcp__*" every MCP tool. Allow rules may not; Claude Code skips such an allow rule.
    def globs(rules: list[str]) -> list[str]:
        return [r.replace("[", "[[]").replace("?", "[?]") for r in rules
                if "*" in r and "(" not in r and not r.startswith(prefix + "__")]

    deny_globs, ask_globs = globs(deny), globs(ask)

    def caught(patterns: list[str], tool: str) -> bool:
        # For the server as a whole, a name no pattern short of a catch-all would match.
        name = prefix + "__" + (tool if tool != "*" else "\x00")
        return any(fnmatchcase(name, p) for p in patterns)

    def state(tool: str, caps: set[str]) -> str:
        named = tool != "*"
        if deny_all or (named and match_any(tool, deny_tools)) or caught(deny_globs, tool):
            return BLOCKED
        if ask_all or (named and match_any(tool, ask_tools)) or caught(ask_globs, tool):
            return ASKS
        if mode in ("bypassPermissions", "auto") or allow_all or (named and match_any(tool, allow_tools)):
            return AUTO
        return BLOCKED if mode == "dontAsk" else ASKS

    return ToolPolicy(state=state, mentioned=sorted(set(allow_tools + deny_tools + ask_tools)))
