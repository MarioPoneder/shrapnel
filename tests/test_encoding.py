"""Printing a report never fails on a character the output stream cannot encode.

Non-ASCII characters are built with chr() so this file stays plain ASCII.
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from shrapnel.cli import main

CJK = "".join(chr(c) for c in (0x6F22, 0x5B57, 0x30B5, 0x30FC, 0x30D0))  # five characters outside cp1252
LONE_SURROGATE_JSON = "bad" + "\\" + "ud800" + "name"  # the JSON escape for a lone surrogate


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def home_with_server(tmp: Path, name_json: str) -> Path:
    """A home whose only MCP server has the given name, written as raw JSON text.

    The server holds a literal credential, so its name is in a finding title and with that in
    every output format, the short default one included.
    """
    home = tmp / "home"
    write(home / ".claude" / "settings.json", "{}")
    write(home / ".claude.json", '{"mcpServers": {"%s": {"command": "srv", "env": {"API_TOKEN": "abcdef0123456789"}}}}' % name_json)
    return home


def run_main(monkeypatch, argv: list[str], encoding: str, env: dict | None = None) -> tuple[int, bytes]:
    """Run the CLI with stdout replaced by a strict stream in the given encoding."""
    raw = io.BytesIO()
    monkeypatch.setattr("os.environ", {"PATH": "/bin", **(env or {})})
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding=encoding, errors="strict"))
    code = main(argv)
    sys.stdout.flush()
    return code, raw.getvalue()


def test_legacy_code_page_stream_is_switched_to_utf8(tmp_path, monkeypatch):
    home = home_with_server(tmp_path, CJK)
    for extra in ([], ["--verbose"]):
        code, out = run_main(monkeypatch, ["scan", "--no-project", "--home", str(home), *extra], "cp1252")
        assert code == 0
        assert CJK in out.decode("utf-8"), extra


def test_encoding_chosen_with_pythonioencoding_is_kept(tmp_path, monkeypatch):
    home = home_with_server(tmp_path, CJK)
    code, out = run_main(monkeypatch, ["scan", "--no-project", "--home", str(home)], "latin-1",
                         env={"PYTHONIOENCODING": "latin-1"})
    text = out.decode("latin-1")
    assert code == 0
    assert "\\u6f22" in text  # written as an escape, not dropped, and no exception
    assert chr(0xB7) in text  # the separator between tags is in latin-1 and stays as it is


def test_lone_surrogate_does_not_crash_any_format(tmp_path, monkeypatch):
    home = home_with_server(tmp_path, LONE_SURROGATE_JSON)
    for extra in ([], ["--verbose"], ["--format", "json"]):
        code, out = run_main(monkeypatch, ["scan", "--no-project", "--home", str(home), *extra], "utf-8")
        assert code == 0, extra
        out.decode("utf-8")
        assert b"bad" in out and b"name" in out, extra


def test_output_file_is_utf8_and_survives_a_lone_surrogate(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("os.environ", {"PATH": "/bin"})
    for i, (name, expect) in enumerate(((CJK, CJK), (LONE_SURROGATE_JSON, "bad"))):
        home = home_with_server(tmp_path / str(i), name)
        for fmt in ("text", "md"):
            out = tmp_path / f"report-{i}.{fmt}"
            assert main(["scan", "--no-project", "--home", str(home), "--format", fmt, "-o", str(out)]) == 0
            assert expect in out.read_bytes().decode("utf-8"), (fmt, i)
        out = tmp_path / f"report-{i}.json"
        assert main(["scan", "--no-project", "--home", str(home), "--format", "json", "-o", str(out)]) == 0
        [server] = [s for a in json.loads(out.read_bytes().decode("utf-8"))["agents"] for s in a["mcp_servers"]]
        assert server["name"].startswith(expect)


def test_unwritable_output_path_is_an_error_not_a_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("os.environ", {"PATH": "/bin"})
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    missing = tmp_path / "no-such-folder" / "report.md"
    assert main(["scan", "--no-project", "--home", str(tmp_path / "home"), "-o", str(missing)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_piped_output_from_a_real_process(tmp_path):
    """End to end, the way a Windows CI runner or `shrapnel scan > report.txt` runs it."""
    home = home_with_server(tmp_path, CJK)
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    # On Linux and macOS, ask for the plain C locale so the pipe is ASCII, as strict as cp1252.
    env.update({"LC_ALL": "C", "LANG": "C", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0"})
    proc = subprocess.run(
        [sys.executable, "-m", "shrapnel.cli", "scan", "--no-project", "--home", str(home), "--verbose"],
        capture_output=True, env=env,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")[-400:]
    assert CJK in proc.stdout.decode("utf-8")
