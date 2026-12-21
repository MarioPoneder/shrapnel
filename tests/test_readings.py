"""Joining the readings of one agent: what is kept, in which order, and how long it takes.

readings.scan_all() scans an agent once per reading and joins the profiles into the one with
the worse findings. An entry that the profile already holds is not added again, a plugin is
replaced by a copy that is switched on, and a server by a copy that may do more.
"""

import json
import subprocess
import sys
from pathlib import Path

from shrapnel.context import ScanContext
from shrapnel.model import AgentProfile, Hook, McpServer, Plugin, Severity
from shrapnel.readings import scan_all
from shrapnel.scan import run


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def join(tmp: Path, *passes: AgentProfile, shown: int) -> AgentProfile:
    """scan_all() over prepared passes. The pass at `shown` has the worse findings, so the others are joined into it."""
    ctx = ScanContext(home=tmp, project=None, environ={})
    left = list(passes)

    def scan_once(ctx: ScanContext) -> AgentProfile | None:
        if not left:
            return None
        profile = left.pop(0)
        if profile is passes[shown]:
            ctx.add("SH007", Severity.LOW, profile.agent, "the worse reading", "")
        return profile

    return scan_all(ctx, [("A", "without A"), ("B", "without B")], scan_once)


def hook(command: str, source: str = "~/.claude/settings.json") -> Hook:
    return Hook("X", "Stop", command, source)


def server(name: str, source: str = "~/.claude.json", auto: bool = False, enabled: bool = True, **capabilities: str) -> McpServer:
    return McpServer("X", name, "user", source, "stdio", f"{name}-mcp", auto_approved=auto, enabled=enabled,
                     capabilities={cap: {"state": state, "tools": [], "basis": "config"} for cap, state in capabilities.items()})


def test_entries_are_joined_in_their_order_and_an_entry_already_held_is_not_added(tmp_path):
    shown = AgentProfile(agent="X", allow_rules=["a", "a", "b"], deny_rules=[], notes=["n"],
                         hooks=[hook("a.sh"), hook("a.sh"), hook("b.sh")])
    second = AgentProfile(agent="X", allow_rules=["c", "b", "c", "a", "d"], deny_rules=["x", "x"], notes=["m", "n"],
                          hooks=[hook("c.sh"), hook("b.sh"), hook("c.sh"), hook("b.sh", "./.claude/settings.json")])
    third = AgentProfile(agent="X", allow_rules=["e", "d", "a"], deny_rules=["y", "x"], hooks=[hook("b.sh", "./.claude/settings.json"), hook("d.sh")])
    merged = join(tmp_path, second, shown, third, shown=1)
    assert merged is shown
    # What the shown reading held twice stays twice; what another reading holds twice is added once.
    assert merged.allow_rules == ["a", "a", "b", "c", "d", "e"]
    assert merged.deny_rules == ["x", "y"]
    assert merged.notes == ["n", "m", "approval, sandbox and network are shown without A: that reading has the worse findings"]
    assert [(h.command, h.source) for h in merged.hooks] == [
        ("a.sh", "~/.claude/settings.json"), ("a.sh", "~/.claude/settings.json"), ("b.sh", "~/.claude/settings.json"),
        ("c.sh", "~/.claude/settings.json"), ("b.sh", "./.claude/settings.json"), ("d.sh", "~/.claude/settings.json")]


def test_a_plugin_is_replaced_in_place_by_a_copy_that_is_switched_on(tmp_path):
    shown = AgentProfile(agent="X", plugins=[Plugin("X", "p@m", False, "~/p"), Plugin("X", "q@m", True, "~/q"), Plugin("X", "p@m", False, "~/p")])
    other = AgentProfile(agent="X", plugins=[Plugin("X", "p@m", True, "~/p", hook_count=2), Plugin("X", "r@m", False, "~/r"),
                                             Plugin("X", "q@m", False, "~/q"), Plugin("X", "p@m", True, "~/other"),
                                             Plugin("X", "r@m", True, "~/r"), Plugin("X", "p@m", True, "~/p", hook_count=7)])
    merged = join(tmp_path, other, shown, shown=1)
    # The first plugin with a name and path is the one compared and replaced; once on, it stays as it is.
    assert [(p.name, p.path, p.enabled, p.hook_count) for p in merged.plugins] == [
        ("p@m", "~/p", True, 2), ("q@m", "~/q", True, 0), ("p@m", "~/p", False, 0), ("r@m", "~/r", True, 0), ("p@m", "~/other", True, 0)]


def test_a_server_is_replaced_in_place_by_a_copy_that_may_do_more(tmp_path):
    shown = AgentProfile(agent="X", mcp_servers=[server("a", **{"send data out": "asks"}), server("b", auto=True), server("c", enabled=False)])
    other = AgentProfile(agent="X", mcp_servers=[
        server("a", auto=True, **{"send data out": "blocked"}),         # auto-approved: more than asking
        server("b"),                                                    # less than the copy held
        server("d"), server("d", auto=True),                            # new, then replaced by the next copy
        server("a", "./.mcp.json", **{"send data out": "auto"}),        # another file: another server
        server("c", enabled=True),
        server("a", auto=True, **{"send data out": "auto"}),            # more again
        server("a", auto=True, **{"send data out": "asks"}),            # less than the last
    ])
    merged = join(tmp_path, shown, other, shown=0)
    assert [(s.name, s.source, s.enabled, s.auto_approved, [i["state"] for i in s.capabilities.values()]) for s in merged.mcp_servers] == [
        ("a", "~/.claude.json", True, True, ["auto"]), ("b", "~/.claude.json", True, True, []), ("c", "~/.claude.json", True, False, []),
        ("d", "~/.claude.json", True, True, []), ("a", "./.mcp.json", True, False, ["auto"])]
    assert merged.notes == []  # the first pass is the one shown: nothing to say


def scan(home: Path, proj: Path):
    report = run(ScanContext(home=home, project=proj, environ={}, platform="linux"))
    return next(a for a in report.agents if a.agent == "Claude Code")


def test_the_same_rule_hook_and_server_in_the_user_project_and_local_files(tmp_path):
    stop = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify.sh"}]}]}}

    def files(tmp: Path, project: dict) -> tuple[Path, Path]:
        home, proj = tmp / "home", tmp / "proj"
        write(home / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(npm test)", "Read(./a)"], "deny": ["Read(./.env)"]}, **stop})
        write(proj / ".claude" / "settings.json", {"permissions": {"allow": ["Read(./b)", "Bash(npm test)"], "deny": ["Read(./.env)", "Read(./x)"]},
                                                   **project})
        write(proj / ".claude" / "settings.local.json", {"permissions": {"allow": ["Bash(npm test)", "Read(./c)", "Read(./b)"]}, **stop})
        write(home / ".claude.json", {"mcpServers": {"db": {"command": "pg-mcp"}},
                                      "projects": {proj.as_posix(): {"mcpServers": {"db": {"command": "pg-mcp"}}}}})
        write(proj / ".mcp.json", {"mcpServers": {"db": {"command": "pg-mcp"}}})
        return home, proj

    servers = [("db", "user", "~/.claude.json"), ("db", "local", "~/.claude.json"), ("db", "project", "./.mcp.json")]
    # The reading with the project's files is the one shown: every file's entries, in the order the files are read.
    cc = scan(*files(tmp_path / "louder", stop))
    assert not any("without this project's files" in n for n in cc.notes)
    assert cc.allow_rules == ["Bash(npm test)", "Read(./a)", "Read(./b)", "Bash(npm test)", "Bash(npm test)", "Read(./c)", "Read(./b)"]
    assert cc.deny_rules == ["Read(./.env)", "Read(./.env)", "Read(./x)"]
    assert [(h.command, h.source) for h in cc.hooks] == [("notify.sh", "~/.claude/settings.json"), ("notify.sh", "./.claude/settings.json"),
                                                         ("notify.sh", "./.claude/settings.local.json")]
    assert [(s.name, s.scope, s.source) for s in cc.mcp_servers] == servers
    # The project turns the sandbox on, so the reading without it is shown and what the project adds is joined into it.
    cc = scan(*files(tmp_path / "quieter", {"sandbox": {"enabled": True}}))
    assert any("without this project's files" in n for n in cc.notes)
    assert cc.allow_rules == ["Bash(npm test)", "Read(./a)", "Read(./b)", "Read(./c)"]
    assert cc.deny_rules == ["Read(./.env)", "Read(./x)"]
    assert [(h.command, h.source) for h in cc.hooks] == [("notify.sh", "~/.claude/settings.json"), ("notify.sh", "./.claude/settings.local.json")]
    assert [(s.name, s.scope, s.source) for s in cc.mcp_servers] == servers


def completes(code: str, seconds: int, *arguments: str) -> bool:
    """Run code in a process of its own and report whether it ended in time."""
    try:
        subprocess.run([sys.executable, "-c", code, *arguments], timeout=seconds, check=True)
    except subprocess.TimeoutExpired:
        return False
    return True


JOIN_MANY = """
import sys
from pathlib import Path

from shrapnel.context import ScanContext
from shrapnel.model import AgentProfile, Hook, McpServer, Plugin, Severity
from shrapnel.readings import scan_all

n = int(sys.argv[2])
full = AgentProfile(
    agent="X",
    allow_rules=[f"Read(./docs/{i}.md)" for i in range(n)],
    deny_rules=[f"Read(./secrets/{i}.pem)" for i in range(n)],
    hooks=[Hook("X", "PostToolUse", f"./lint.sh {i}", "./.claude/settings.local.json") for i in range(n)],
    plugins=[Plugin("X", f"p{i}@market", True, "not on disk") for i in range(n)],
    mcp_servers=[McpServer("X", f"s{i}", "project", "./.mcp.json", "stdio", f"node srv{i}.js", enabled=False) for i in range(n)],
)
shown = AgentProfile(agent="X")
left = [full, shown]


def scan_once(ctx):
    profile = left.pop(0)
    if profile is shown:
        ctx.add("SH007", Severity.LOW, "X", "Sandbox is not enabled", "")
    return profile


merged = scan_all(ScanContext(home=Path(sys.argv[1]), project=None, environ={}), [("project", "without this project's files")], scan_once)
assert merged is shown
assert [len(x) for x in (merged.allow_rules, merged.deny_rules, merged.hooks, merged.plugins, merged.mcp_servers)] == [n] * 5
"""


def test_joining_a_reading_with_many_entries_takes_linear_time(tmp_path):
    # A project file with 30,000 rules, hooks, plugins or servers is a megabyte or less. Each entry was
    # searched for in the list it was added to: with these sizes that took minutes.
    assert completes(JOIN_MANY, 60, str(tmp_path), "30000")
