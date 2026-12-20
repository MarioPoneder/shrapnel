"""Cursor, Gemini CLI and VS Code.

Coverage here is narrower than for Claude Code and Codex: MCP servers plus the
few permission keys listed below. Each profile says so in its notes.

These three are read leniently: comments and trailing commas are removed when strict JSON
parsing fails. VS Code's own files are JSON with comments, Gemini CLI strips comments from
settings.json before parsing, and Cursor is built on VS Code. Reading a file the agent
would reject over-reports; skipping a file the agent accepts would hide what it allows.
"""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..reading import list_dir
from ..model import AgentProfile, Severity
from ..util import read_json, rule_has_credential, scrub_rule
from .mcp_json import parse_servers
from ..allow_rules import risky_gemini_tool


def scan_cursor(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(agent="Cursor", approval="not read yet", shell_sandbox="not read yet", network="not read yet")
    paths = [("user", ctx.home / ".cursor" / "mcp.json")]
    if ctx.project and ctx.project != ctx.home:
        paths.append(("project", ctx.project / ".cursor" / "mcp.json"))
    for scope, path in paths:
        if (data := read_json(path, lenient=True)) is not None:
            profile.config_files.append(ctx.show(path))
            profile.mcp_servers += parse_servers(ctx, "Cursor", data.get("mcpServers"), scope, path)

    cli = ctx.home / ".cursor" / "cli-config.json"
    if (data := read_json(cli, lenient=True)) is not None:
        profile.config_files.append(ctx.show(cli))
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allow = [r for r in perms.get("allow") if isinstance(r, str)] if isinstance(perms.get("allow"), list) else []
        profile.allow_rules = [scrub_rule(r) for r in allow]
        profile.deny_rules = [scrub_rule(r) for r in perms.get("deny") if isinstance(r, str)] if isinstance(perms.get("deny"), list) else []
        profile.approval = "Cursor CLI: asks unless an allow rule matches"
        for r in allow:
            if r.replace(" ", "") in {"Shell(*)", "Shell(**)"}:
                ctx.add(
                    "SH003",
                    Severity.MEDIUM,
                    "Cursor",
                    f"Cursor CLI allow rule '{r}' approves every shell command",
                    "An injected instruction can run any command without a prompt.",
                    cli,
                )
    if not profile.config_files and not (ctx.home / ".cursor").is_dir():
        return None
    profile.notes.append("Cursor editor auto-run and allowlist settings live in its app database and are not read yet")
    return profile


def scan_gemini(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(agent="Gemini CLI", approval="default: asks", shell_sandbox="not read yet", network="not read yet")
    paths = [("user", ctx.home / ".gemini" / "settings.json")]
    if ctx.project and ctx.project != ctx.home:
        paths.append(("project", ctx.project / ".gemini" / "settings.json"))
    for scope, path in paths:
        data = read_json(path, lenient=True)  # Gemini CLI strips comments before it parses
        if data is None:
            continue
        profile.config_files.append(ctx.show(path))
        servers = parse_servers(ctx, "Gemini CLI", data.get("mcpServers"), scope, path)
        profile.mcp_servers += servers
        tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
        if tools.get("autoAccept") is True or data.get("autoAccept") is True:
            profile.approval = "autoAccept: safe read-only tools run without asking"
        sandbox = tools.get("sandbox", data.get("sandbox"))
        if sandbox not in (None, False):
            profile.shell_sandbox = f"sandbox: {sandbox}"
        # tools.allowed: "Tool names that bypass the confirmation dialog", for example
        # run_shell_command(git). The text in brackets is matched as a command prefix.
        for entry in tools.get("allowed") or [] if isinstance(tools.get("allowed"), list) else []:
            if isinstance(entry, str):
                # An entry holds a command prefix, which can hold a token. It is printed only
                # after the same redaction as a Claude Code permission rule.
                shown = scrub_rule(entry)
                profile.allow_rules.append(shown)
                if rule_has_credential(entry):
                    ctx.add(
                        "SH002",
                        Severity.HIGH,
                        "Gemini CLI",
                        f"tools.allowed entry '{ctx.show.text(shown)[:60]}' has a credential written into it",
                        "The entry holds a command with the secret in it. Anything that can read this file, "
                        "including the agent itself, gets the credential. Remove the entry and pass the "
                        "secret through an environment variable.",
                        path,
                    )
                if risky_gemini_tool(entry):
                    ctx.add(
                        "SH003",
                        Severity.MEDIUM,
                        "Gemini CLI",
                        f"tools.allowed entry '{shown}' approves code execution or network access without a prompt",
                        "Gemini CLI runs matching shell commands without the confirmation dialog, so an "
                        "injected instruction can run its own code or send data out. Narrow the entry to "
                        "the exact command prefix you need.",
                        path,
                    )
    if not profile.config_files and not (ctx.home / ".gemini").is_dir():
        return None
    return profile


def _vscode_user_files(ctx: ScanContext) -> list[Path]:
    """The user-level mcp.json of the default profile and of each named profile.

    VS Code keeps a profile's files in its User folder, where its documentation places
    settings.json: %APPDATA%\\Code\\User on Windows, ~/Library/Application Support/Code/User on
    macOS and ~/.config/Code/User on Linux, with named profiles under profiles/<id>.
    """
    if ctx.platform.startswith("win"):
        # Derived from the home folder, not from %APPDATA%: with --home the variable still
        # points at the caller's own profile. A roaming profile moved elsewhere is not followed.
        base = ctx.home / "AppData" / "Roaming"
    elif ctx.platform == "darwin":
        base = ctx.home / "Library" / "Application Support"
    else:
        base = ctx.home / ".config"
    files: list[Path] = []
    for product in ("Code", "Code - Insiders"):
        user = base / product / "User"
        files.append(user / "mcp.json")
        files += [p / "mcp.json" for p in list_dir(user / "profiles")]
    return files


def scan_vscode(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(
        agent="VS Code (Copilot)",
        approval="not read yet",
        shell_sandbox="not read yet",
        network="not read yet",
    )
    sources = [("user", path) for path in _vscode_user_files(ctx)]
    if ctx.project:
        sources.append(("project", ctx.project / ".vscode" / "mcp.json"))
    for scope, path in sources:
        data = read_json(path, lenient=True)  # VS Code reads its JSON files with comments and trailing commas
        if data is None:
            continue
        profile.config_files.append(ctx.show(path))
        profile.mcp_servers += parse_servers(ctx, "VS Code (Copilot)", data.get("servers"), scope, path)
    if not profile.config_files:
        return None
    profile.notes.append("MCP servers only: the workspace mcp.json and the user-level mcp.json of each profile")
    return profile
