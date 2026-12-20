"""Scan one agent under every plausible reading of where its files are, and keep the worst.

Some things decide which files an agent obeys without shrapnel being able to tell how they
stand when the agent runs: an environment variable such as CLAUDE_CONFIG_DIR that is set in
this shell but perhaps not in the one the agent starts from, or a cache file the user can
write that claims to come from the organisation. Picking one reading can make the report
quieter than the machine is. So the agent is scanned once per reading, every finding from
every reading is reported, and the summary line of the agent is taken from the reading with
the worst findings.
"""

from __future__ import annotations

from collections.abc import Callable
from itertools import combinations

from .context import ScanContext
from .model import AgentProfile, Finding, McpServer


def scan_all(ctx: ScanContext, switches: list[tuple[str, str]],
             scan_once: Callable[[ScanContext], AgentProfile | None]) -> AgentProfile | None:
    """Run `scan_once` with every combination of `switches` ignored, and merge the results.

    Each switch is (name, what ignoring it means in words). The first pass ignores nothing:
    it reads the files the way this environment points at them. Its profile is kept unless
    another pass has worse findings.
    """
    before = list(ctx.findings)
    ignored_before = set(ctx.ignored)
    passes: list[tuple[list[str], AgentProfile, list[Finding]]] = []
    try:
        for n in range(len(switches) + 1):
            for chosen in combinations(switches, n):
                ctx.findings[:] = []
                ctx.ignored = ignored_before | {name for name, _ in chosen}
                profile = scan_once(ctx)
                if profile is not None:
                    passes.append(([label for _, label in chosen], profile, list(ctx.findings)))
    finally:
        ctx.ignored = ignored_before
        ctx.findings[:] = before
    if not passes:
        return None

    def weight(entry) -> list[int]:
        return sorted((f.severity.rank for f in entry[2]), reverse=True)

    worst = passes[0]
    for entry in passes[1:]:
        if weight(entry) > weight(worst):
            worst = entry
    labels, profile, _ = worst

    merged: dict[str, Finding] = {}
    for _, _, findings in passes:
        for f in findings:
            if f.key not in merged or f.severity.rank > merged[f.key].severity.rank:
                merged[f.key] = f
    ctx.findings.extend(merged.values())

    for _, other, _ in passes:
        if other is profile:
            continue
        for name in ("config_files", "write_scope", "allow_rules", "deny_rules", "ask_rules", "notes"):
            mine = getattr(profile, name)
            mine.extend(x for x in getattr(other, name) if x not in mine)
        profile.hooks.extend(h for h in other.hooks if h not in profile.hooks)
        for plugin in other.plugins:
            twin = next((p for p in profile.plugins if (p.name, p.path) == (plugin.name, plugin.path)), None)
            if twin is None:
                profile.plugins.append(plugin)
            elif plugin.enabled and not twin.enabled:
                profile.plugins[profile.plugins.index(twin)] = plugin
        for server in other.mcp_servers:
            twin = next((s for s in profile.mcp_servers if _same(s, server)), None)
            if twin is None:
                profile.mcp_servers.append(server)
            elif _reach(server) > _reach(twin):
                profile.mcp_servers[profile.mcp_servers.index(twin)] = server
    if labels:
        profile.notes.append("approval, sandbox and network are shown " + " and ".join(labels)
                             + ": that reading has the worse findings")
    return profile


def _same(a: McpServer, b: McpServer) -> bool:
    return (a.name, a.scope, a.source, a.plugin, a.target) == (b.name, b.scope, b.source, b.plugin, b.target)


def _reach(s: McpServer) -> tuple:
    """How much a server may do, for choosing between two readings of the same server."""
    states = [info.get("state") for info in s.capabilities.values() if isinstance(info, dict)]
    return (s.enabled, s.auto_approved, states.count("auto"), states.count("asks"))
