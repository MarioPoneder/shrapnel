"""VS Code MCP servers are read from the workspace and from each profile's user-level mcp.json.

The servers format is the same in both files (code.visualstudio.com/docs/copilot/reference/mcp-configuration).
The user folder is the one documented for settings.json (code.visualstudio.com/docs/configure/settings).
"""

import json
from pathlib import Path

import pytest

from shrapnel.context import ScanContext
from shrapnel.scan import run

SERVER = {"servers": {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}}


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def vscode(home: Path, platform: str, proj: Path | None = None, env: dict | None = None):
    report = run(ScanContext(home=home, project=proj, environ=env or {}, platform=platform))
    return report, next((a for a in report.agents if a.agent == "VS Code (Copilot)"), None)


@pytest.mark.parametrize("platform,folder", [
    ("win32", "AppData/Roaming/Code/User"),
    ("darwin", "Library/Application Support/Code/User"),
    ("linux", ".config/Code/User"),
    ("linux", ".config/Code - Insiders/User"),
    ("linux", ".config/Code/User/profiles/1a2b3c4d"),
])
def test_user_level_mcp_json_is_read_without_a_project(tmp_path, platform, folder):
    write(tmp_path / folder / "mcp.json", SERVER)
    report, agent = vscode(tmp_path, platform)
    assert agent is not None and [(s.name, s.scope) for s in agent.mcp_servers] == [("db", "user")]
    assert "SH002" in [f.rule for f in report.findings]


def test_the_callers_appdata_is_not_followed_into_another_home(tmp_path):
    # With --home, %APPDATA% still names the caller's own profile. Following it would list the
    # caller's servers, with their paths, in a report about another home.
    home, mine = tmp_path / "home", tmp_path / "mine"
    home.mkdir()
    write(mine / "Code" / "User" / "mcp.json", SERVER)
    for name in ("APPDATA", "AppData"):
        assert vscode(home, "win32", env={name: str(mine)})[1] is None, name
    write(home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json", SERVER)
    report, agent = vscode(home, "win32", env={"APPDATA": str(mine)})
    assert len(agent.config_files) == 1 and [s.name for s in agent.mcp_servers] == ["db"]


def test_workspace_and_user_files_together_with_comments(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    write(home / ".config" / "Code" / "User" / "mcp.json", '{\n  // mine\n  "servers": {"a": {"command": "a"},},\n}')
    write(proj / ".vscode" / "mcp.json", {"servers": {"b": {"url": "https://b.example/mcp"}}})
    report, agent = vscode(home, "linux", proj)
    assert [(s.name, s.scope) for s in agent.mcp_servers] == [("a", "user"), ("b", "project")]
    assert len(agent.config_files) == 2 and report.unreadable == []


def test_no_vscode_files_means_no_vscode_agent(tmp_path):
    (tmp_path / ".config" / "Code" / "User").mkdir(parents=True)
    assert vscode(tmp_path, "linux")[1] is None
