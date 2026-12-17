"""Runs every reader and adds the findings that need the whole picture."""

from __future__ import annotations

import platform
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum

from . import __version__
from .agents import claude_code, codex, others
from .context import ScanContext
from .credentials import find_credential_files, secret_env_names
from .capabilities import ASKS, AUTO, HIGH_IMPACT, MONEY, SEND, label
from .model import AgentProfile, McpServer, Report, Severity

READERS = [claude_code.scan, codex.scan, others.scan_cursor, others.scan_gemini, others.scan_vscode]

# Findings that mean the agent can take some action without asking.
UNPROMPTED_RULES = {"SH001", "SH003", "SH006", "SH012"}


def acts_unprompted(ctx: ScanContext, agent: str) -> bool:
    return any(f.agent == agent and f.rule in UNPROMPTED_RULES for f in ctx.findings)


def run(ctx: ScanContext) -> Report:
    agents: list[AgentProfile] = []
    for reader in READERS:
        profile = reader(ctx)
        if profile is not None:
            agents.append(profile)

    for a in agents:
        for server in a.mcp_servers:
            if server.enabled:
                mcp_findings(ctx, a.agent, server)

    creds = find_credential_files(ctx)
    env_names = secret_env_names(ctx)
    unprompted = [a.agent for a in agents if acts_unprompted(ctx, a.agent)]

    if creds and agents:
        kinds = sorted({c.kind for c in creds})
        if unprompted:
            ctx.add(
                "SH009",
                Severity.HIGH,
                ", ".join(unprompted),
                f"{len(creds)} credential files are readable by an agent that can act without asking",
                "Found: " + "; ".join(kinds) + ". None of these agents confines file reads by default, "
                "so an injected instruction could read them and send them out.",
            )
        else:
            ctx.add(
                "SH009",
                Severity.LOW,
                "all agents",
                f"{len(creds)} credential files are within reach of your agents",
                "Found: " + "; ".join(kinds) + ". Reads outside the project should still prompt you. "
                "Deny rules or sandbox read limits would remove them from reach entirely.",
            )

    if env_names and agents:
        ctx.add(
            "SH010",
            Severity.MEDIUM if unprompted else Severity.LOW,
            ", ".join(unprompted) if unprompted else "all agents",
            f"{len(env_names)} secret-named environment variable{'s are' if len(env_names) != 1 else ' is'} inherited by agents started from this shell",
            "Commands the agent runs see these variables. Names are listed in the report; values were not read.",
        )

    order = {s: s.rank for s in Severity}
    ctx.findings.sort(key=lambda f: (-order[f.severity], f.rule, f.agent, f.title))
    report = Report(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        host=platform.system(),
        project=_project_name(ctx),
        agents=agents,
        credential_files=creds,
        secret_env_names=env_names,
        findings=ctx.findings,
    )
    # Config values are free text: a command line, a hook command or a directory list can
    # spell out the home folder. Every string in the report goes through the same filter, so
    # no output format can show the username.
    _map_strings(report, ctx.show.text)
    return report


def _project_name(ctx: ScanContext) -> str | None:
    """The project folder's own name. Scanning from the home folder must not print the username."""
    if ctx.project is None:
        return None
    if ctx.project in ctx.show.homes:
        return "~"
    return ctx.project.name or str(ctx.project)


def _map_strings(node, fn):
    """Apply fn to every string held by a dataclass, list or dict, in place."""
    if isinstance(node, Enum):
        return node
    if isinstance(node, str):
        return fn(node)
    if isinstance(node, list):
        node[:] = [_map_strings(x, fn) for x in node]
    elif isinstance(node, dict):
        for k in node:
            node[k] = _map_strings(node[k], fn)
    elif is_dataclass(node):
        for f in fields(node):
            setattr(node, f.name, _map_strings(getattr(node, f.name), fn))
    return node


def _join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _deny_hint(agent: str, server: McpServer, tools: list[str]) -> str:
    if not tools:
        return ""
    if agent == "Claude Code":
        prefix = f"mcp__plugin_{server.plugin}_{server.name}" if server.plugin else f"mcp__{server.name}"
        rules = ", ".join(f'"{prefix}__{t}"' for t in tools[:6])
        return f" To keep the rest of the server but block these tools, add {rules} to permissions.deny."
    if agent == "Codex":
        plugin_id = server.scope[len("plugin "):] if server.scope.startswith("plugin ") else ""
        table = f'plugins."{plugin_id}".mcp_servers.{server.name}' if plugin_id else f"mcp_servers.{server.name}"
        names = ", ".join(f'"{t}"' for t in tools[:6])
        return f" To block these tools, add disabled_tools = [{names}] under [{table}] in config.toml."
    if agent == "Gemini CLI":
        return f" To block these tools, add them to excludeTools for this server: {', '.join(tools[:6])}."
    return ""


def mcp_findings(ctx: ScanContext, agent: str, server: McpServer) -> None:
    """SH012 / SH013 from assessed capabilities, or SH006 when only the approval is known."""
    where = f"MCP server '{server.name}'" + (f" from plugin '{server.plugin}'" if server.plugin else "")
    by_state: dict[str, list[tuple[str, dict]]] = {AUTO: [], ASKS: []}
    for cap in HIGH_IMPACT:
        info = server.capabilities.get(cap)
        if info and info["state"] in by_state:
            by_state[info["state"]].append((cap, info))

    def describe(items: list[tuple[str, dict]]) -> tuple[str, list[str], bool]:
        words = _join([label(c, server.kind) for c, _ in items])
        tools: list[str] = []
        for _, i in items:  # most consequential capability first
            tools += [t for t in i["tools"] if t and t not in tools]
        guessed = all(i["basis"] == "guess" for _, i in items)
        return words, tools, guessed

    def evidence(tools: list[str], guessed: bool) -> str:
        if guessed:
            return (f" This is a guess from the server's name and address ({server.kind or 'unknown kind'}); "
                    "shrapnel does not start servers, so it has not seen the tool list.")
        return f" Tools: {', '.join(tools[:6])}{' and more' if len(tools) > 6 else ''}."

    if by_state[AUTO]:
        words, tools, guessed = describe(by_state[AUTO])
        money = any(c == MONEY for c, _ in by_state[AUTO])
        sev = Severity.CRITICAL if money else Severity.HIGH
        if guessed:
            sev = Severity.HIGH if money else Severity.MEDIUM
        ctx.add(
            "SH012",
            sev,
            agent,
            f"{agent} can {'probably ' if guessed else ''}{words} through {where} without asking",
            "An injected instruction can do this with no prompt."
            + (" Sending is also how stolen data leaves." if any(c == SEND for c, _ in by_state[AUTO]) else "")
            + evidence(tools, guessed) + (f" {server.note}" if server.note else "") + _deny_hint(agent, server, tools),
            server.source,
        )
    elif server.auto_approved and not server.capabilities:
        ctx.add(
            "SH006",
            Severity.MEDIUM,
            agent,
            f"Tools of {where} run without asking",
            "shrapnel could not tell what this server does. Whatever it can do, an injected "
            "instruction can do too, with no prompt.",
            server.source,
        )

    if by_state[ASKS]:
        words, tools, guessed = describe(by_state[ASKS])
        ctx.add(
            "SH013",
            Severity.LOW,
            agent,
            f"{agent} can {'probably ' if guessed else ''}{words} through {where} after asking you",
            "A prompt is the only check. Approving it in a hurry is enough." + evidence(tools, guessed)
            + (f" {server.note}" if server.note else "") + _deny_hint(agent, server, tools),
            server.source,
        )
