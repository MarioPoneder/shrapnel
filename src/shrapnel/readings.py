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
from .model import AgentProfile, Finding, Hook, McpServer


# The switch that scans as if no project had been given. What a repository's own files say
# holds inside that repository only: the same user settings are in force in every other
# folder, and in this one until it is trusted. So a project file can add findings and can
# never take away one that the user's or the organisation's files raise.
PROJECT = "project"
WITHOUT_PROJECT = (PROJECT, "without this project's files")


def scan_all(ctx: ScanContext, switches: list[tuple[str, str]],
             scan_once: Callable[[ScanContext], AgentProfile | None]) -> AgentProfile | None:
    """Run `scan_once` with every combination of `switches` ignored, and merge the results.

    Each switch is (name, what ignoring it means in words). The first pass ignores nothing:
    it reads the files the way this environment points at them. Its profile is kept unless
    another pass has worse findings.
    """
    before = list(ctx.findings)
    ignored_before = set(ctx.ignored)
    project = ctx.project
    passes: list[tuple[list[str], AgentProfile, list[Finding]]] = []
    try:
        for n in range(len(switches) + 1):
            for chosen in combinations(switches, n):
                ctx.findings[:] = []
                ctx.ignored = ignored_before | {name for name, _ in chosen}
                ctx.project = None if PROJECT in ctx.ignored else project
                profile = scan_once(ctx)
                if profile is not None:
                    passes.append(([label for _, label in chosen], profile, list(ctx.findings)))
    finally:
        ctx.ignored = ignored_before
        ctx.project = project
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

    # A finding that several passes raise is reported once. Two findings that one pass raises
    # with the same key, such as two hooks on one event with a credential each, stay two.
    merged: dict[str, list[Finding]] = {}
    for _, _, findings in passes:
        mine: dict[str, list[Finding]] = {}
        for f in findings:
            mine.setdefault(f.key, []).append(f)
        for key, group in mine.items():
            known = merged.setdefault(key, [])
            for i, f in enumerate(group):
                if i >= len(known):
                    known.append(f)
                elif f.severity.rank > known[i].severity.rank:
                    known[i] = f
    ctx.findings.extend(f for group in merged.values() for f in group)

    for _, other, _ in passes:
        if other is profile:
            continue
        # What the profile already holds is looked up in a set or a dict. Searching the list
        # for every entry of the other pass took quadratic time: minutes for a project file
        # with tens of thousands of rules, hooks or servers.
        for name in ("config_files", "write_scope", "allow_rules", "deny_rules", "ask_rules", "notes"):
            mine = getattr(profile, name)
            held = set(mine)
            for x in getattr(other, name):
                if x not in held:
                    held.add(x)
                    mine.append(x)
        hooks = {_hook_key(h) for h in profile.hooks}
        for h in other.hooks:
            if _hook_key(h) not in hooks:
                hooks.add(_hook_key(h))
                profile.hooks.append(h)
        # Where the first plugin with each name and path is, and the first copy of each server.
        plugins: dict[tuple, int] = {}
        for i, p in enumerate(profile.plugins):
            plugins.setdefault((p.name, p.path), i)
        for plugin in other.plugins:
            twin = plugins.get((plugin.name, plugin.path))
            if twin is None:
                plugins[plugin.name, plugin.path] = len(profile.plugins)
                profile.plugins.append(plugin)
            elif plugin.enabled and not profile.plugins[twin].enabled:
                profile.plugins[twin] = plugin
        servers: dict[tuple, int] = {}
        for i, s in enumerate(profile.mcp_servers):
            servers.setdefault(_server_key(s), i)
        for server in other.mcp_servers:
            twin = servers.get(_server_key(server))
            if twin is None:
                servers[_server_key(server)] = len(profile.mcp_servers)
                profile.mcp_servers.append(server)
            elif _reach(server) > _reach(profile.mcp_servers[twin]):
                profile.mcp_servers[twin] = server
    if labels:
        profile.notes.append("approval, sandbox and network are shown " + " and ".join(labels)
                             + ": that reading has the worse findings")
    return profile


def _server_key(s: McpServer) -> tuple:
    """What two passes' copies of one server have in common."""
    return (s.name, s.scope, s.source, s.plugin, s.target)


def _hook_key(h: Hook) -> tuple:
    """A hook as a value a set can hold: the four fields that two equal hooks share."""
    return (h.agent, h.event, h.command, h.source)


def _reach(s: McpServer) -> tuple:
    """How much a server may do, for choosing between two readings of the same server."""
    states = [info.get("state") for info in s.capabilities.values() if isinstance(info, dict)]
    return (s.enabled, s.auto_approved, states.count("auto"), states.count("asks"))
