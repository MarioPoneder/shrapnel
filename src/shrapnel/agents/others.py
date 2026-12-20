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
from ..model import AgentProfile, Severity
from ..util import read_json, scrub_rule
from .mcp_json import parse_servers


def scan_cursor(ctx: ScanContext) -> AgentProfile | None:
    profile = AgentProfile(agent="Cursor", approval="not read yet", shell_sandbox="not read yet", network="not read yet")
    paths = [("user", ctx.home / ".cursor" / "mcp.json")]
    if ctx.project:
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
    if ctx.project:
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
    if not profile.config_files and not (ctx.home / ".gemini").is_dir():
        return None
    return profile


def scan_vscode(ctx: ScanContext) -> AgentProfile | None:
    if not ctx.project:
        return None
    path = ctx.project / ".vscode" / "mcp.json"
    data = read_json(path, lenient=True)  # VS Code reads its JSON files with comments and trailing commas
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
