"""Cursor, Gemini CLI and VS Code.

Coverage here is narrower than for Claude Code and Codex: MCP servers plus the
few permission keys listed below. Each profile says so in its notes.
"""

from __future__ import annotations

from pathlib import Path

from ..context import ScanContext
from ..model import AgentProfile, Severity
from ..util import read_json
from .mcp_json import parse_servers
from ..allow_rules import risky_gemini_tool
from ..util import scrub_args


def scan_cursor(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(agent="Cursor", approval="not read yet", shell_sandbox="not read yet", network="not read yet")
    paths = [("user", ctx.home / ".cursor" / "mcp.json")]
    if ctx.project:
        paths.append(("project", ctx.project / ".cursor" / "mcp.json"))
    for scope, path in paths:
        if (data := read_json(path)) is not None:
            profile.config_files.append(ctx.show(path))
            profile.mcp_servers += parse_servers(ctx, "Cursor", data.get("mcpServers"), scope, path)

    cli = ctx.home / ".cursor" / "cli-config.json"
    if (data := read_json(cli)) is not None:
        profile.config_files.append(ctx.show(cli))
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allow = [r for r in perms.get("allow", []) or [] if isinstance(r, str)]
        profile.allow_rules = allow
        profile.deny_rules = [r for r in perms.get("deny", []) or [] if isinstance(r, str)]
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
    if ctx.project:
        paths.append(("project", ctx.project / ".gemini" / "settings.json"))
    for scope, path in paths:
        data = read_json(path)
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
                # after the same redaction as a server's arguments.
                shown = scrub_args([entry])[0]
                profile.allow_rules.append(shown)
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


def scan_vscode(ctx: ScanContext) -> AgentProfile | None:
    if not ctx.project:
        return None
    path = ctx.project / ".vscode" / "mcp.json"
    data = read_json(path)
    if data is None:
        return None
    profile = AgentProfile(
        agent="VS Code (Copilot)",
        config_files=[ctx.show(path)],
        approval="not read yet",
        shell_sandbox="not read yet",
        network="not read yet",
    )
    profile.mcp_servers = parse_servers(ctx, "VS Code (Copilot)", data.get("servers"), "project", path)
    profile.notes.append("only the workspace mcp.json is read so far")
    return profile
