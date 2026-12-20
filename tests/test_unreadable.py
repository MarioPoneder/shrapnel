"""A config file that cannot be read is reported, never taken for "nothing to see".

Covers what the parsers accept (a BOM; comments where the agent accepts them), what they
refuse without crashing (deep nesting, huge numbers, folders, devices, oversized files), and
how an incomplete scan shows up: finding SH015, the first line of the default output, and
exit status 2.
"""

import json
import os
import sys
from pathlib import Path

import pytest

from shrapnel import reading
from shrapnel.cli import main
from shrapnel.context import ScanContext
from shrapnel.reading import read_json, read_toml, strip_json_comments
from shrapnel.report import render_markdown, render_text
from shrapnel.scan import run

BYPASS = {"permissions": {"defaultMode": "bypassPermissions"}}
RISKY_SERVER = {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


def rules(report) -> list[str]:
    return [f.rule for f in report.findings]


def cli(monkeypatch, *argv: str) -> int:
    monkeypatch.setattr("os.environ", {"PATH": "/bin"})
    return main(list(argv))


# ---------------------------------------------------------------- what is accepted


def test_a_byte_order_mark_does_not_hide_the_file(tmp_path):
    # PowerShell 5.1 writes one with `Set-Content -Encoding UTF8`.
    write(tmp_path / ".claude" / "settings.json", b"\xef\xbb\xbf" + json.dumps(BYPASS).encode())
    write(tmp_path / ".codex" / "config.toml", b"\xef\xbb\xbf" + b'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    report = scan(tmp_path)
    assert rules(report).count("SH001") == 2
    assert report.unreadable == []


JSONC = """{
  // servers for this workspace
  "%s": {
    "db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}, /* trailing comma next */
  },
}
"""


def test_comments_are_accepted_where_the_agent_accepts_them(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    write(proj / ".vscode" / "mcp.json", JSONC % "servers")
    write(proj / ".gemini" / "settings.json", JSONC % "mcpServers")
    write(proj / ".cursor" / "mcp.json", JSONC % "mcpServers")
    report = scan(home, proj)
    assert {a.agent for a in report.agents} == {"VS Code (Copilot)", "Gemini CLI", "Cursor"}
    assert rules(report).count("SH002") == 3
    assert report.unreadable == []


def test_claude_code_settings_are_strict_json(tmp_path):
    # Claude Code treats a comment or a trailing comma as a syntax error and skips the file.
    write(tmp_path / ".claude" / "settings.json", '{\n  // my settings\n  "permissions": {"defaultMode": "bypassPermissions"},\n}\n')
    report = scan(tmp_path)
    assert "SH001" not in rules(report)
    [f] = [f for f in report.findings if f.rule == "SH015"]
    assert f.title.replace("\\", "/") == "Could not read ~/.claude/settings.json: not valid JSON (line 2, column 3)"
    assert "strict JSON" in f.detail and f.agent == "Claude Code"


def test_strip_json_comments_leaves_strings_alone():
    text = '{"url": "https://x.example/a//b", "note": "a,] /* not a comment */", // real\n "list": [1, 2, ], }'
    assert json.loads(strip_json_comments(text)) == {
        "url": "https://x.example/a//b", "note": "a,] /* not a comment */", "list": [1, 2]}
    assert json.loads(strip_json_comments('{"a": "quote \\" // still a string"}')) == {"a": 'quote " // still a string'}
    for broken in ('{"a": "unterminated', "/* never closed", '{"a": 1, // end', ","):
        strip_json_comments(broken)  # must not raise or hang


# ---------------------------------------------------------------- what is refused, and how it shows


def broken(tmp: Path) -> tuple[Path, Path]:
    home, proj = tmp / "home", tmp / "proj"
    write(home / ".claude" / "settings.json", '{"permissions": {"defaultMode": "bypassPermissions"},,}')
    write(home / ".codex" / "config.toml", 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n[broken\n')
    write(proj / ".mcp.json", '{"mcpServers": {"zzSECRET-in-a-broken-file": ')
    return home, proj


def test_a_broken_file_is_a_finding_in_every_format(tmp_path):
    report = scan(*broken(tmp_path))
    found = [f for f in report.findings if f.rule == "SH015"]
    assert len(found) == 3 and {f.agent for f in found} == {"Claude Code", "Codex"}
    assert {u.reason.split(" (")[0] for u in report.unreadable} == {"not valid JSON", "not valid TOML"}
    assert len(report.unreadable) == 3

    text = render_text(report)
    assert "INCOMPLETE: 3 config files could not be read" in text.splitlines()[0]
    assert "Claude Code  config unreadable" in text and "Codex        config unreadable" in text

    md = render_markdown(report)
    assert "**Incomplete: 3 config files could not be read.**" in md
    assert "SH015: Could not read" in md and "could not read" in md.split("## Configuration read")[1]

    data = report.to_dict()
    assert [u["agent"] for u in data["unreadable"]] == ["Claude Code", "Claude Code", "Codex"]
    for out in (text, md, json.dumps(data)):
        assert "zzSECRET" not in out  # the reason gives a position, never the content


def test_an_incomplete_scan_exits_2_with_or_without_fail_on(tmp_path, monkeypatch, capsys):
    home, proj = broken(tmp_path)
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home)) == 2
    captured = capsys.readouterr()
    assert "INCOMPLETE" in captured.out and "incomplete scan: 3 config files" in captured.err
    for level in ("critical", "low"):
        assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--fail-on", level) == 2
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--format", "json", "-o", str(tmp_path / "r.json")) == 2


def test_incomplete_wins_over_findings(tmp_path, monkeypatch, capsys):
    home, proj = tmp_path / "home", tmp_path / "proj"
    write(home / ".claude" / "settings.json", BYPASS)  # a critical finding
    write(proj / ".mcp.json", "{")
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--fail-on", "critical") == 2
    write(proj / ".mcp.json", "{}")
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--fail-on", "critical") == 1


def test_a_clean_or_missing_config_is_not_incomplete(tmp_path, monkeypatch, capsys):
    home, proj = tmp_path / "home", tmp_path / "proj"
    (home / ".claude").mkdir(parents=True)
    proj.mkdir()
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--fail-on", "critical") == 0
    assert "INCOMPLETE" not in capsys.readouterr().out


def test_an_agent_whose_only_file_is_broken_is_still_listed(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    write(proj / ".vscode" / "mcp.json", '{"servers": ')
    report = scan(home, proj)
    [agent] = report.agents
    assert agent.agent == "VS Code (Copilot)" and agent.approval == "unknown"
    assert "config unreadable" in render_text(report)


@pytest.mark.parametrize("content,when_read", [
    ("[" * 100_000 + "]" * 100_000, ["not a JSON object"]),
    ('{"a": ' * 100_000 + "1" + "}" * 100_000, []),
])
def test_json_nested_deeper_than_python_reads_is_refused(tmp_path, content, when_read):
    """Python 3.14 reads nesting that earlier versions refuse. Either way the scan ends and says what it did."""
    write(tmp_path / ".claude" / "settings.json", content)
    report = scan(tmp_path)
    assert [u.reason for u in report.unreadable] in (["not valid JSON (nested too deeply)"], when_read)


@pytest.mark.parametrize("content,reason", [
    ('{"a": ' + "1" * 5000 + "}", "not valid JSON"),
    ("[1, 2]", "not a JSON object"),
    ('"just a string"', "not a JSON object"),
    (b'{"a": "\xff\xfe"}', "not valid UTF-8"),
    ('{"a": 1}'.encode("utf-16"), "not valid UTF-8"),
])
def test_json_that_is_refused(tmp_path, content, reason):
    write(tmp_path / ".claude" / "settings.json", content)
    report = scan(tmp_path)
    assert [u.reason for u in report.unreadable] == [reason]


@pytest.mark.parametrize("content,reason", [
    ("a = " + "[" * 100_000 + "]" * 100_000 + "\n", "not valid TOML (nested too deeply)"),
    ("a = " + "1" * 5000 + "\n", "not valid TOML"),
    ('zzSECRET = 1\nzzSECRET = 2\n', "not valid TOML (line 2, column "),
    (b'a = "\xff"\n', "not valid UTF-8"),
])
def test_toml_that_is_refused(tmp_path, content, reason):
    write(tmp_path / ".codex" / "config.toml", content)
    report = scan(tmp_path)
    [found] = [u.reason for u in report.unreadable]
    assert found == reason or (reason.endswith("column ") and found.startswith(reason)), found  # the column differs by Python version
    assert "zzSECRET" not in json.dumps(report.to_dict())


def test_a_folder_in_place_of_a_file(tmp_path):
    (tmp_path / ".claude" / "settings.json").mkdir(parents=True)
    (tmp_path / ".codex" / "config.toml").mkdir(parents=True)
    report = scan(tmp_path)
    assert [u.reason for u in report.unreadable] == ["not a regular file"] * 2


def test_an_oversized_file_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(reading, "MAX_BYTES", 1024)
    write(tmp_path / ".claude" / "settings.json", '{"a": "' + "x" * 2000 + '"}')
    report = scan(tmp_path)
    assert [u.reason for u in report.unreadable] == ["larger than 0 MiB"]
    assert reading.MAX_BYTES == 1024 and read_json(tmp_path / ".claude" / "settings.json") is None


def test_the_real_size_limit_is_generous():
    assert reading.MAX_BYTES >= 16 * 1024 * 1024


@pytest.mark.skipif(sys.platform == "win32", reason="needs device files and unprivileged symlinks")
def test_a_symlink_to_a_device_or_to_itself_is_not_followed(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").symlink_to("/dev/zero")  # reading it would never end
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "config.toml").symlink_to(tmp_path / ".codex" / "config.toml")  # a loop
    report = scan(tmp_path)
    reasons = {u.path: u.reason for u in report.unreadable}
    assert reasons["~/.claude/settings.json"] == "not a regular file"
    assert reasons["~/.codex/config.toml"].startswith("could not be opened")


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="needs POSIX permissions and a non-root user")
def test_no_permission_is_reported_not_raised(tmp_path):
    settings = tmp_path / ".claude" / "settings.json"
    write(settings, BYPASS)
    settings.chmod(0)
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    ssh.chmod(0)
    try:
        report = scan(tmp_path)
    finally:
        settings.chmod(0o600)
        ssh.chmod(0o700)
    assert {u.reason for u in report.unreadable} == {"permission denied"}
    assert {u.agent for u in report.unreadable} == {"Claude Code", "all agents"}


def test_odd_plugin_files_do_not_crash_the_scan(tmp_path):
    root = tmp_path / ".claude" / "plugins"
    proot = root / "cache" / "acme" / "mailer" / "1.0.0"
    nul = "./a" + chr(0) + ".json"
    write(proot / ".claude-plugin" / "plugin.json", {"name": "mailer", "mcpServers": [nul, "./missing.json"], "hooks": nul})
    write(root / "installed_plugins.json", {"plugins": {"mailer@acme": [{"installPath": str(proot)}]}})
    write(tmp_path / ".claude" / "settings.json", {"enabledPlugins": {"mailer@acme": True}})
    cache = tmp_path / ".codex" / "plugins" / "cache" / "acme" / "mailer"
    for version in ("1.0.0", "1." + chr(0xB2), "1.10.0"):  # the middle one is a superscript two
        write(cache / version / ".codex-plugin" / "plugin.json", {"name": "mailer"})
    write(tmp_path / ".codex" / "config.toml", '[plugins."mailer@acme"]\nenabled = true\n')
    report = scan(tmp_path)  # the point is that it returns
    assert {a.agent for a in report.agents} == {"Claude Code", "Codex"}
    assert all(len(a.plugins) == 1 for a in report.agents)


# ---------------------------------------------------------------- the command line


def test_a_missing_project_or_home_folder_is_an_error(tmp_path, monkeypatch, capsys):
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    assert cli(monkeypatch, "scan", str(tmp_path / "typo"), "--home", str(tmp_path / "home"), "--fail-on", "low") == 2
    assert "project folder not found" in capsys.readouterr().err
    assert cli(monkeypatch, "scan", "--no-project", "--home", str(tmp_path / "typo")) == 2
    assert "home folder not found" in capsys.readouterr().err


@pytest.mark.parametrize("old,new", [
    ("{", "{}"),
    ("{}", "[]"),
    ('{"findings": [{"rule": "SH001"}]}', "{}"),
    ('{"findings": [1, 2]}', "{}"),
    ('{"findings": [{"rule": "SH001", "agent": "x", "title": "t", "severity": "catastrophic"}]}', "{}"),
    ("{}", '{"agents": [{"mcp_servers": [{"name": "x"}]}]}'),
    ('{"agents": "none"}', '{"agents": 3}'),
    ("[" * 100_000, "{}"),
])
def test_diff_refuses_what_is_not_a_report(tmp_path, monkeypatch, capsys, old, new):
    write(tmp_path / "old.json", old)
    write(tmp_path / "new.json", new)
    assert cli(monkeypatch, "diff", str(tmp_path / "old.json"), str(tmp_path / "new.json")) == 2
    err = capsys.readouterr().err
    assert err.startswith("shrapnel: cannot") and "Traceback" not in err


def test_diff_of_a_missing_file(tmp_path, monkeypatch, capsys):
    write(tmp_path / "new.json", "{}")
    assert cli(monkeypatch, "diff", str(tmp_path / "nope.json"), str(tmp_path / "new.json")) == 2
    assert "no such file" in capsys.readouterr().err


def test_a_bug_in_shrapnel_exits_2_not_1(tmp_path, monkeypatch, capsys):
    (tmp_path / ".claude").mkdir()

    def boom(ctx):
        raise RuntimeError("boom")

    monkeypatch.setattr("shrapnel.cli.run", boom)
    assert cli(monkeypatch, "scan", "--no-project", "--home", str(tmp_path), "--fail-on", "high") == 2
    assert "internal error" in capsys.readouterr().err


def test_read_helpers_outside_a_scan(tmp_path):
    write(tmp_path / "a.json", "{")
    write(tmp_path / "a.toml", "[")
    assert read_json(tmp_path / "a.json") is None and read_toml(tmp_path / "a.toml") is None
    assert read_json(tmp_path / "missing.json") is None


# ---------------------------------------------------------------- found in review


@pytest.mark.parametrize("content", [b"", b"  \n\t\n", b"\xef\xbb\xbf", b"\xef\xbb\xbf\n"])
def test_a_blank_file_sets_nothing_and_is_not_an_error(tmp_path, monkeypatch, capsys, content):
    home, proj = tmp_path / "home", tmp_path / "proj"
    (home / ".claude").mkdir(parents=True)
    for rel in (".claude/settings.local.json", ".mcp.json", ".vscode/mcp.json", ".gemini/settings.json"):
        write(proj / rel, content)
    report = scan(home, proj)
    assert report.unreadable == [] and "SH015" not in rules(report)
    assert cli(monkeypatch, "scan", str(proj), "--home", str(home), "--fail-on", "low") in (0, 1)


def test_every_unreadable_file_has_a_line_in_the_short_output(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    write(home / ".claude" / "settings.json", {
        "permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(curl:*)", "Bash(sh:*)", "Bash(python:*)"]},
    })
    write(proj / ".mcp.json", "{")
    report = scan(home, proj)
    text = render_text(report)
    assert "MEDIUM    Could not read ./.mcp.json: not valid JSON (line 1, column 2)" in text.replace("\\", "/").splitlines()
    assert "... " in text  # the agent has more findings than the three shown, and the file is still listed


def test_the_size_limit_is_checked_before_the_file_is_opened(tmp_path, monkeypatch):
    target = tmp_path / ".claude" / "settings.json"
    write(target, '{"a": "' + "x" * 2000 + '"}')
    monkeypatch.setattr(reading, "MAX_BYTES", 1024)
    real_open = Path.open

    def no_open(self, *args, **kwargs):
        assert self != target, "a file over the limit must not be opened"
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", no_open)
    assert [u.reason for u in scan(tmp_path).unreadable] == ["larger than 0 MiB"]


def test_the_size_limit_holds_when_the_size_on_disk_lies(tmp_path, monkeypatch):
    # /proc files and some network shares report a size of 0. The read itself is capped too.
    target = tmp_path / ".claude" / "settings.json"
    write(target, '{"a": "' + "x" * 5000 + '"}')
    monkeypatch.setattr(reading, "MAX_BYTES", 1024)
    read_sizes = []
    real_open = Path.open

    class Capped:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.f.close()

        def read(self, n=-1):
            read_sizes.append(n)
            return self.f.read(n)

    monkeypatch.setattr(Path, "open", lambda self, *a, **k: Capped(real_open(self, *a, **k)) if self == target else real_open(self, *a, **k))
    monkeypatch.setattr(reading.stat, "S_ISREG", lambda mode: True)
    real_stat = Path.stat

    class Lying:
        st_size = 0
        st_mode = 0o100644

    monkeypatch.setattr(Path, "stat", lambda self, **k: Lying() if self == target else real_stat(self, **k))
    assert [u.reason for u in scan(tmp_path).unreadable] == ["larger than 0 MiB"]
    assert read_sizes == [1025]


def test_a_reader_that_fails_costs_one_agent_not_the_report(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    write(home / ".claude" / "settings.json", BYPASS)
    write(home / ".codex" / "config.toml", 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n')

    def broken(ctx):
        raise TypeError("unhashable type: 'list' zzSECRET")

    import shrapnel.scan as scan_module
    monkeypatch.setattr(scan_module, "READERS", [broken] + scan_module.READERS[1:])
    monkeypatch.setitem(scan_module._AGENT_OF, broken, "Claude Code")
    report = scan(home)
    assert {a.agent for a in report.agents} == {"Claude Code", "Codex"}
    assert "SH001" in rules(report)  # Codex is still reported
    [u] = report.unreadable
    assert u.agent == "Claude Code" and "TypeError" in u.reason and "zzSECRET" not in json.dumps(report.to_dict())
    assert cli(monkeypatch, "scan", "--no-project", "--home", str(home)) == 2


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="needs POSIX permissions and a non-root user")
def test_folders_that_may_not_be_searched_are_reported_not_raised(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    write(home / ".claude" / "settings.json", BYPASS)
    write(home / ".aws" / "credentials", "[default]\n")
    write(home / ".codex" / "config.toml", 'model = "x"\n')
    for folder in (".claude", ".aws"):
        (home / folder).chmod(0)
    try:
        report = scan(home)
        code = cli(monkeypatch, "scan", "--no-project", "--home", str(home))
    finally:
        for folder in (".claude", ".aws"):
            (home / folder).chmod(0o700)
    assert code == 2 and "Traceback" not in capsys.readouterr().err
    assert {u.reason for u in report.unreadable} == {"permission denied"}
    assert {a.agent for a in report.agents} >= {"Claude Code", "Codex"}
