"""Render a report as text or Markdown, and compare two JSON reports.

Much of what a report shows was written by whoever wrote the config files: server names,
commands, hook commands, allow rules. Every line passes through safe.visible(), and every
value placed in Markdown through safe.prose() or safe.code().
"""

from __future__ import annotations

from .model import Report, Severity
from .rules import RULES
from .safe import code, prose, visible

ICON = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}


def _cell(text: object) -> str:
    """Prose in a table cell."""
    return prose(text).replace("|", "\\|")


def _lines() -> tuple[list[str], object]:
    """A list of output lines and the function that adds one. Nothing hidden gets past it."""
    out: list[str] = []
    return out, lambda line: out.append(visible(line))


def _counts(report: Report) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in report.findings:
        counts[f.severity.value] += 1
    return counts


UNPROMPTED_RULES = {"SH001", "SH003", "SH006", "SH012"}
# Listed below the agents in the short output, every one of them: credential findings, which
# belong to no single agent, and unreadable files, which must not hide behind "... 3 more".
CROSS_AGENT_RULES = {"SH009", "SH010", "SH015"}


def _incomplete(report: Report, lead: str) -> str:
    """Says that the report is incomplete, when it is. Empty otherwise."""
    n = len(report.unreadable)
    if not n:
        return ""
    return f"{lead}INCOMPLETE: {n} config file{'s' if n != 1 else ''} could not be read"


def _agent_tags(report: Report, agent) -> list[str]:
    tags: list[str] = []
    if any(u.agent == agent.agent for u in report.unreadable):
        tags.append("config unreadable")
    if any(f.agent == agent.agent and f.rule in UNPROMPTED_RULES for f in report.findings):
        tags.append("acts without asking")
    sandbox = agent.shell_sandbox.lower()
    if "no sandbox" in sandbox or sandbox.startswith("none"):
        tags.append("no sandbox")
    elif "not read" not in sandbox and "unknown" not in sandbox:
        tags.append("sandboxed")
    net = agent.network.lower()
    if "unrestricted" in net or "allowed from" in net:
        tags.append("network open")
    elif "limited" in net or "blocked" in net or "no domains" in net:
        tags.append("network limited")
    enabled = [s for s in agent.mcp_servers if s.enabled]
    if enabled:
        auto = sum(1 for s in enabled if s.auto_approved)
        tags.append(f"{len(enabled)} MCP server{'s' if len(enabled) != 1 else ''}"
                    + (f" ({auto} auto-approved)" if auto else ""))
    return tags


def _can_do(server) -> str:
    from .capabilities import READ, label

    if not server.capabilities:
        return "unknown"
    words = {"auto": "without asking", "asks": "after asking", "blocked": "blocked"}
    parts = []
    for cap, info in server.capabilities.items():
        if cap == READ:
            continue
        mark = "?" if info["basis"] == "guess" else ""
        parts.append(f"{label(cap, server.kind)}{mark}: {words[info['state']]}")
    return "; ".join(parts) or "read only"


def render_text(report: Report, top: int = 3) -> str:
    """Short summary: one block per agent with its worst findings."""
    out, w = _lines()
    counts = _counts(report)
    summary = (", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings") + _incomplete(report, ". ")
    where = f" in {report.project}" if report.project else ""
    w(f"shrapnel {report.tool_version}{where}: {summary}")
    w("")
    if not report.agents:
        w("No supported coding agents were found.")
        return "\n".join(out) + "\n"

    width = max(len(a.agent) for a in report.agents)
    for a in report.agents:
        tags = _agent_tags(report, a)
        w(f"{a.agent.ljust(width)}  {' · '.join(tags) if tags else 'nothing notable'}")
        mine = [f for f in report.findings if f.agent == a.agent and f.rule not in CROSS_AGENT_RULES]
        for f in mine[:top]:
            w(f"  {f.severity.value.upper():<8}  {f.title}")
        if len(mine) > top:
            w(f"  ... {len(mine) - top} more")
        w("")

    shared = [f for f in report.findings if f.rule in CROSS_AGENT_RULES]
    for f in shared:
        w(f"{f.severity.value.upper():<8}  {f.title}")
    if shared:
        w("")
    w("Run with --verbose for details, fixes and every MCP server, hook and credential file.")
    return "\n".join(out) + "\n"


def render_markdown(report: Report) -> str:
    out, w = _lines()
    counts = _counts(report)
    w("# Agent blast radius report")
    w("")
    w(f"Generated {report.generated_at} by shrapnel {report.tool_version} on {report.host}"
      + (f", project {code(report.project)}." if report.project else ", no project given."))
    w("")
    if not report.agents:
        w("No supported coding agents were found.")
        return "\n".join(out) + "\n"

    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    w(f"**{len(report.findings)} findings** across {len(report.agents)} agents: {summary or 'none'}.")
    w("")
    if report.unreadable:
        w(f"**{_incomplete(report, '').capitalize()}.** What they allow is not in this report. "
          "Each is listed under Findings as SH015.")
        w("")

    w("## Blast radius by agent")
    w("")
    w("| Agent | Approval | Shell commands | Network | Can write | MCP servers (auto-approved) |")
    w("| --- | --- | --- | --- | --- | --- |")
    for a in report.agents:
        enabled = [s for s in a.mcp_servers if s.enabled]
        auto = [s for s in enabled if s.auto_approved]
        w(f"| {_cell(a.agent)} | {_cell(a.approval)} | {_cell(a.shell_sandbox)} | {_cell(a.network)} | "
          f"{_cell(', '.join(a.write_scope) or 'unknown')} | {len(enabled)} ({len(auto)}) |")
    w("")

    w("## Findings")
    w("")
    if not report.findings:
        w("No findings.")
    for f in report.findings:
        w(f"### {ICON[f.severity.value]} {f.rule}: {prose(f.title)}")
        w("")
        w(prose(f.detail))
        w("")
        meta = f"Agent: {prose(f.agent)}."
        if f.source:
            meta += f" Source: {code(f.source)}."
        w(f"_{meta} Rule: {RULES.get(f.rule, '')}._")
        w("")

    servers = [s for a in report.agents for s in a.mcp_servers]
    if servers:
        w("## MCP servers")
        w("")
        w("| Agent | Server | Scope | Enabled | Runs | Can do (without asking / after asking / blocked) | Env vars it gets |")
        w("| --- | --- | --- | --- | --- | --- | --- |")
        for s in servers:
            w(f"| {_cell(s.agent)} | {_cell(s.name)} | {_cell(s.scope)} | {'yes' if s.enabled else 'no'} | "
              f"{code(s.target, cell=True)} | {_cell(_can_do(s))} | {_cell(', '.join(s.env_keys) or '-')} |")
        w("")
        w("Capabilities come from a catalogue of checked servers where one matches, otherwise from tool names "
          "in your rules, otherwise from a guess based on the server's name (marked with ?).")
        w("")

    plugins = [pl for a in report.agents for pl in a.plugins]
    if plugins:
        w("## Plugins")
        w("")
        w("| Agent | Plugin | Enabled | MCP servers | Hook commands | Location |")
        w("| --- | --- | --- | --- | --- | --- |")
        for pl in plugins:
            w(f"| {_cell(pl.agent)} | {_cell(pl.name)} | {'yes' if pl.enabled else 'no'} | "
              f"{_cell(', '.join(pl.mcp_servers) or '-')} | {pl.hook_count} | {code(pl.path, cell=True)} |")
        w("")

    hooks = [h for a in report.agents for h in a.hooks]
    if hooks:
        w("## Hooks")
        w("")
        w("| Agent | Event | Command | Source |")
        w("| --- | --- | --- | --- |")
        for h in hooks:
            w(f"| {_cell(h.agent)} | {_cell(h.event)} | {code(h.command, cell=True)} | {code(h.source, cell=True)} |")
        w("")

    if report.credential_files or report.secret_env_names:
        w("## Credentials within reach")
        w("")
        for c in report.credential_files:
            w(f"- {code(c.path)}: {prose(c.kind)}")
        if report.secret_env_names:
            w(f"- Environment variables (names only): {', '.join(code(n) for n in report.secret_env_names)}")
        w("")

    w("## Configuration read")
    w("")
    for a in report.agents:
        files = ", ".join(code(p) for p in a.config_files) or "agent folder found, no config files"
        w(f"- **{prose(a.agent)}**: {files}")
        for n in a.notes:
            w(f"    - {prose(n)}")
    w("")
    w("shrapnel reads configuration only. It never runs MCP servers, never contacts the network, "
      "and never writes secret values into this report.")
    return "\n".join(out) + "\n"


def diff(old: dict, new: dict) -> str:
    """Markdown summary of what changed between two JSON reports."""
    def fkey(f: dict) -> str:
        return f"{f['rule']}|{f['agent']}|{f['title']}|{f.get('source', '')}"

    def skey(s: dict) -> str:
        return f"{s['agent']}|{s['name']}|{s['scope']}"

    old_f = {fkey(f): f for f in old.get("findings", [])}
    new_f = {fkey(f): f for f in new.get("findings", [])}
    old_s = {skey(s): s for a in old.get("agents", []) for s in a.get("mcp_servers", [])}
    new_s = {skey(s): s for a in new.get("agents", []) for s in a.get("mcp_servers", [])}

    out, w = _lines()
    w(f"# Blast radius changes: {prose(old.get('generated_at'))} to {prose(new.get('generated_at'))}")
    w("")
    sections = [
        ("New findings", [new_f[k] for k in new_f.keys() - old_f.keys()]),
        ("Resolved findings", [old_f[k] for k in old_f.keys() - new_f.keys()]),
    ]
    for title, items in sections:
        w(f"## {title} ({len(items)})")
        w("")
        for f in sorted(items, key=lambda f: (-Severity(f["severity"]).rank, f["rule"])):
            w(f"- **{prose(f['severity'].upper())}** {prose(f['rule'])} {prose(f['agent'])}: {prose(f['title'])}")
        w("")
    added = sorted(new_s.keys() - old_s.keys())
    removed = sorted(old_s.keys() - new_s.keys())
    w(f"## MCP servers added ({len(added)}) and removed ({len(removed)})")
    w("")
    for word, servers, keys in (("added", new_s, added), ("removed", old_s, removed)):
        for k in keys:
            w(f"- {word}: {prose(servers[k]['agent'])} / {prose(servers[k]['name'])} ({prose(servers[k]['scope'])})")
    w("")
    return "\n".join(out)
