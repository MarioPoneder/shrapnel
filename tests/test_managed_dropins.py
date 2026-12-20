"""A managed-settings.d folder that cannot be listed is reported, not taken for "no policy"."""

import json
from pathlib import Path

from shrapnel.context import ScanContext
from shrapnel.report import render_text
from shrapnel.scan import run


def test_an_unlistable_drop_in_folder_makes_the_scan_incomplete(tmp_path, monkeypatch):
    home, managed = tmp_path / "home", tmp_path / "Program Files" / "ClaudeCode"
    (home / ".claude").mkdir(parents=True)
    drop_ins = managed / "managed-settings.d"
    drop_ins.mkdir(parents=True)
    (drop_ins / "10-mode.json").write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}), encoding="utf-8")

    def scan():
        return run(ScanContext(home=home, project=None, environ={"ProgramFiles": str(tmp_path / "Program Files")}, platform="win32"))

    assert "SH001" in [f.rule for f in scan().findings]

    # The same folder when it may not be listed. chmod cannot do this on Windows, so the
    # listing itself is made to fail the way the operating system would.
    real = Path.iterdir

    def iterdir(self):
        if self == drop_ins:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    report = scan()
    assert "SH001" not in [f.rule for f in report.findings]
    [unread] = report.unreadable
    assert unread.reason == "permission denied" and unread.agent == "Claude Code" and unread.path.endswith("managed-settings.d")
    text = render_text(report)
    assert "INCOMPLETE: 1 config file could not be read" in text.splitlines()[0]
    assert any(line.startswith("MEDIUM    Could not read ") and "managed-settings.d" in line for line in text.splitlines())
