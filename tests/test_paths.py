"""The home folder is shown as ~ in every output, on every platform.

A report is meant to be shared, so the username must not appear in it: not in a file path, and
not inside a command line, a hook command or a directory list copied from a config file.
"""

import json
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from shrapnel.cli import main
from shrapnel.context import ScanContext
from shrapnel.report import render_markdown, render_text
from shrapnel.scan import run
from shrapnel.util import PathDisplay

WIN_HOME = PureWindowsPath(r"C:\Users\Zaphod")
POSIX_HOME = PurePosixPath("/home/zaphod")


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def outputs(report) -> dict[str, str]:
    return {"text": render_text(report), "md": render_markdown(report), "json": json.dumps(report.to_dict())}


def test_paths_use_forward_slashes_after_the_tilde():
    show = PathDisplay(WIN_HOME, PureWindowsPath(r"D:\work\proj"))
    assert show(WIN_HOME / ".claude" / "settings.json") == "~/.claude/settings.json"
    assert show(PureWindowsPath(r"D:\work\proj\.claude\settings.json")) == "./.claude/settings.json"
    assert show(WIN_HOME) == "~"
    assert show(PureWindowsPath(r"D:\work\proj")) == "."
    assert show(r"C:\Program Files\ClaudeCode\managed-settings.json") == r"C:\Program Files\ClaudeCode\managed-settings.json"


def test_windows_home_matches_whatever_the_case_or_slash():
    show = PathDisplay(WIN_HOME)
    assert show(r"c:\users\zaphod\.codex\config.toml") == "~/.codex/config.toml"
    assert show("C:/Users/Zaphod/.codex/config.toml") == "~/.codex/config.toml"


@pytest.mark.parametrize("spelling", [
    r"C:\Users\Zaphod\tools\srv.exe",
    r"c:\users\zaphod\tools\srv.exe",
    "C:/Users/Zaphod/tools/srv.exe",
    "c:/Users/Zaphod/tools/srv.exe",
    r"C:\\Users\\Zaphod\\tools\\srv.exe",  # backslashes doubled by an extra layer of quoting
    "file:///C:/Users/Zaphod/tools/srv.exe",
    "/c/Users/Zaphod/tools/srv.exe",  # Git Bash
    "/mnt/c/Users/Zaphod/tools/srv.exe",  # WSL
    r"node --import file:///C:/Users/Zaphod/x.mjs 'C:\Users\Zaphod\y.mjs'",
    r"cl -IC:\Users\Zaphod\include main.c",  # glued to a flag
    "file:///c%3A/Users/Zaphod/x.mjs",  # the colon URL-encoded
    "vscode-remote://wsl+ubuntu/mnt/c/Users/Zaphod/proj",
    "docker run -v/c/Users/Zaphod:/data img",
])
def test_windows_home_inside_free_text(spelling):
    out = PathDisplay(WIN_HOME).text(spelling)
    assert "zaphod" not in out.lower()
    assert "~" in out


def test_home_with_a_space_is_also_found_url_encoded():
    show = PathDisplay(PureWindowsPath(r"C:\Users\Ford Prefect"))
    assert "Ford" not in show.text("file:///C:/Users/Ford%20Prefect/x.mjs")
    assert "Ford" not in show.text(r'"C:\Users\Ford Prefect\x.cmd" --flag')


def test_posix_home_inside_free_text():
    show = PathDisplay(POSIX_HOME)
    assert show.text("/home/zaphod/bin/hook.sh --dir /home/zaphod") == "~/bin/hook.sh --dir ~"
    assert show.text("file:///home/zaphod/x.mjs") == "file://~/x.mjs"
    assert show.text("Working directories include '/home/zaphod'.") == "Working directories include '~'."


def test_posix_home_glued_to_a_one_letter_flag():
    show = PathDisplay(POSIX_HOME)
    assert show.text("cc -I/home/zaphod/include -L/home/zaphod/lib x.c") == "cc -I~/include -L~/lib x.c"
    assert show.text("docker run -v/home/zaphod:/data img") == "docker run -v~:/data img"
    assert show.text("--dir=/home/zaphod/x") == "--dir=~/x"
    assert show.text("x-I/home/zaphod") == "x-I/home/zaphod"  # not a flag: part of a longer word


def test_a_long_run_of_slashes_does_not_stall_the_search():
    import time
    for home in (PureWindowsPath(r"\\fileserver\homes\Zaphod"), WIN_HOME, POSIX_HOME):
        show = PathDisplay(home)
        for text in ("\\" * 200_000, "/" * 400_000, "C:" + "\\" * 200_000, "/c" + "/" * 400_000, "-I" * 200_000, "/mnt/c" * 70_000):
            start = time.perf_counter()
            show.text(text)
            assert time.perf_counter() - start < 2, (home, text[:8])
    unc = PathDisplay(PureWindowsPath(r"\\fileserver\homes\Zaphod"))
    assert unc.text(r"\\fileserver\homes\Zaphod\x and //FileServer/homes/zaphod/y") == r"~\x and ~/y"


def test_a_longer_or_nested_name_is_not_mistaken_for_home():
    show = PathDisplay(POSIX_HOME)
    assert show.text("/home/zaphodbeeblebrox/x") == "/home/zaphodbeeblebrox/x"
    assert show.text("/srv/home/zaphod/x") == "/srv/home/zaphod/x"
    win = PathDisplay(WIN_HOME)
    assert win.text(r"C:\Users\Zaphod2\x") == r"C:\Users\Zaphod2\x"
    assert win.text(r"D:\Users\Zaphod\x") == r"D:\Users\Zaphod\x"


def test_posix_home_is_case_sensitive_except_on_macos(monkeypatch):
    monkeypatch.setattr("sys.platform", "linux")
    assert PathDisplay(POSIX_HOME).text("/home/Zaphod/x") == "/home/Zaphod/x"
    monkeypatch.setattr("sys.platform", "darwin")
    assert PathDisplay(PurePosixPath("/Users/zaphod")).text("/users/Zaphod/x") == "~/x"


def test_a_root_home_is_left_alone():
    assert PathDisplay(PurePosixPath("/")).text("/etc/passwd") == "/etc/passwd"


def test_unresolved_spelling_of_home_is_an_alias():
    show = PathDisplay(PurePosixPath("/data/home/zaphod"), aliases=[POSIX_HOME])
    assert show(POSIX_HOME / ".claude.json") == "~/.claude.json"
    assert show.text("/home/zaphod/x and /data/home/zaphod/y") == "~/x and ~/y"


def leaky_home(tmp: Path) -> tuple[Path, Path]:
    """Config that spells out the home folder in free-text values, in both slash styles."""
    home, proj = tmp / "Zaphod Beeblebrox" / "home", tmp / "proj"
    native, posix = str(home), home.as_posix()
    write(home / ".claude" / "settings.json", {
        "permissions": {"allow": [f"Read({posix}/notes/**)"], "additionalDirectories": [native, f"{posix}/other"]},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": f"{native}/hooks/done.sh --log {posix}/log"}]}]},
        "sandbox": {"enabled": True, "filesystem": {"allowWrite": [f"{posix}/cache"]}},
    })
    write(home / ".claude.json", {"mcpServers": {
        "files": {"command": f"{native}/bin/srv", "args": ["--root", posix, f"file:///{posix.lstrip('/')}/x.mjs"]},
    }})
    write(home / ".codex" / "config.toml",
          f'[sandbox_workspace_write]\nwritable_roots = ["{posix}/scratch"]\n'
          f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "{posix}/hooks/codex.sh"\n')
    write(proj / ".claude" / "settings.json",
          {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": f"{posix}/hooks/start.sh"}]}]}})
    return home, proj


def test_no_output_format_spells_out_the_home_folder(tmp_path):
    home, proj = leaky_home(tmp_path)
    report = run(ScanContext(home=home, project=proj, environ={}, platform="linux"))
    assert any(h.command.startswith("~") for a in report.agents for h in a.hooks)
    for name, text in outputs(report).items():
        assert "Zaphod" not in text, name
        assert str(home) not in text and home.as_posix() not in text, name
    md = outputs(report)["md"]
    assert "`~/.claude/settings.json`" in md and "`./.claude/settings.json`" in md
    assert "\\" not in "".join(p for a in report.agents for p in a.config_files)


def test_scanning_from_the_home_folder_does_not_name_it(tmp_path):
    home = tmp_path / "zaphod"
    write(home / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    write(home / ".mcp.json", {"mcpServers": {"x": {"command": "srv"}}})
    report = run(ScanContext(home=home, project=home, environ={}, platform="linux"))
    assert report.project == "~"
    for name, text in outputs(report).items():
        assert "zaphod" not in text, name
    assert "~/.mcp.json" in outputs(report)["md"]


def test_scanning_from_the_home_folder_reads_user_files_once(tmp_path):
    home = tmp_path / "zaphod"
    write(home / ".claude" / "settings.json", {
        "permissions": {"allow": ["Bash(curl:*)"]},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify.sh"}]}]},
    })
    write(home / ".codex" / "config.toml",
          '[mcp_servers.db]\ncommand = "pg-mcp"\n[mcp_servers.db.env]\nPGPASSWORD = "hunter2hunter2"\n')
    write(home / ".cursor" / "mcp.json", {"mcpServers": {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}})
    write(home / ".gemini" / "settings.json", {"mcpServers": {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}})
    report = run(ScanContext(home=home, project=home, environ={}, platform="linux"))
    keys = [f.key for f in report.findings]
    assert len(keys) == len(set(keys)), keys
    assert not [f for f in report.findings if f.rule == "SH005"]  # a user hook is not a repository hook
    for agent in report.agents:
        assert len(agent.config_files) == len(set(agent.config_files)), agent.agent
        assert len(agent.mcp_servers) <= 1, agent.agent


def test_cli_output_hides_home(tmp_path, monkeypatch, capsys):
    home, proj = leaky_home(tmp_path)
    monkeypatch.setattr("os.environ", {"PATH": "/bin"})
    for extra in ([], ["--verbose"], ["--format", "json"]):
        main(["scan", str(proj), "--home", str(home), *extra])
        assert "Zaphod" not in capsys.readouterr().out, extra


@pytest.mark.parametrize("other", [
    "/home/john.doe/.ssh/id_ed25519",
    "/home/john smith/.ssh/id_ed25519",
    "cat '/home/john smith/notes.txt'",
    "/home/john-old/x",
    "/home/john%20smith/x",
    "/home/john@work/x",
    "/home/johné/x",
])
def test_a_sibling_folder_that_starts_with_the_home_name_is_left_alone(other):
    assert PathDisplay(PurePosixPath("/home/john")).text(other) == other


def test_a_sibling_folder_on_windows_is_left_alone():
    show = PathDisplay(PureWindowsPath(r"C:\Users\John"))
    for other in (r"C:\Users\John.Doe\x", r"C:\Users\John Smith\x", "C:/Users/John Smith/x"):
        assert show.text(other) == other


def test_home_is_still_found_before_a_full_stop_or_a_second_argument():
    show = PathDisplay(PurePosixPath("/home/john"))
    assert show.text("The folder is /home/john.") == "The folder is ~."
    assert show.text("cp /home/john /tmp/x") == "cp ~ /tmp/x"
    assert show.text("ls /home/john --all") == "ls ~ --all"
    assert show.text("ls /home/john and more") == "ls ~ and more"
    assert show.text("/home/john/.ssh/id /home/john") == "~/.ssh/id ~"


def test_a_long_name_after_home_does_not_stall_the_search():
    show = PathDisplay(PurePosixPath("/home/john"))
    text = "/home/john " + "a" * 200 + " "
    out = show.text(text * 2_000)
    assert out.count("~") == 2_000 and "john" not in out


def test_titles_replace_the_home_folder_before_they_are_cut(tmp_path):
    home, proj = tmp_path / ("zaphod" * 12), tmp_path / "proj"  # longer than a title's 60 characters
    where = home.as_posix()
    rule = f"Bash(curl -H 'Authorization: Bearer abcdefghij0123456789abcdefghij' {where}/x)"
    write(proj / ".claude" / "settings.json", {
        "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": f"{where}/hooks/start.sh"}]}]},
    })
    write(home / ".claude" / "settings.json", {"permissions": {"allow": [rule]}})
    report = run(ScanContext(home=home, project=proj, environ={}, platform="linux"))
    titles = {f.rule: f.title for f in report.findings}
    assert "'~/hooks/start.sh'" in titles["SH005"]
    assert "~/x" in titles["SH002"]
    for name, text in outputs(report).items():
        assert "zaphod" not in text, name
