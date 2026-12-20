"""Config and credential files are found where each platform and environment variable puts them.

Sources: code.claude.com/docs/en/managed-settings (managed files and their order),
code.claude.com/docs/en/env-vars (CLAUDE_CONFIG_DIR), cli.github.com/manual/gh_help_environment
and docs.cloud.google.com/docs/authentication/application-default-credentials.
"""

import json
import os
from pathlib import Path, PureWindowsPath

from shrapnel.agents.claude_code import _merge, _project_entry
from shrapnel.context import ScanContext
from shrapnel.scan import run

BYPASS = {"permissions": {"defaultMode": "bypassPermissions"}}


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None, env: dict | None = None, platform: str = "linux"):
    return run(ScanContext(home=home, project=proj, environ=env or {}, platform=platform))


def rules(report) -> list[str]:
    return [f.rule for f in report.findings]


def claude(report):
    return next(a for a in report.agents if a.agent == "Claude Code")


def test_windows_managed_settings_live_in_program_files(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    write(tmp_path / "Program Files" / "ClaudeCode" / "managed-settings.json", BYPASS)
    for name in ("ProgramFiles", "PROGRAMFILES"):  # os.environ upper-cases names on Windows
        report = scan(home, env={name: str(tmp_path / "Program Files")}, platform="win32")
        assert "SH001" in rules(report), name
        assert "managed" in claude(report).approval


def test_the_old_programdata_folder_is_not_read(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    write(tmp_path / "ProgramData" / "ClaudeCode" / "managed-settings.json", BYPASS)
    env = {"ProgramFiles": str(tmp_path / "Program Files"), "ProgramData": str(tmp_path / "ProgramData")}
    assert "SH001" not in rules(scan(home, env=env, platform="win32"))


def test_managed_drop_ins_merge_in_alphabetical_order(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    managed = tmp_path / "Program Files" / "ClaudeCode"
    write(managed / "managed-settings.json", {"permissions": {"allow": ["Bash(npm test)"]}, "sandbox": {"enabled": True}})
    write(managed / "managed-settings.d" / "20-later.json", {"sandbox": {"enabled": False}})
    write(managed / "managed-settings.d" / "10-first.json",
          {"permissions": {"allow": ["Bash(curl:*)", "Bash(npm test)"]}, "sandbox": {"enabled": True, "network": {"allowedDomains": ["a.example"]}}})
    write(managed / "managed-settings.d" / ".hidden.json", BYPASS)
    write(managed / "managed-settings.d" / "notes.txt", json.dumps(BYPASS))
    report = scan(home, env={"ProgramFiles": str(tmp_path / "Program Files")}, platform="win32")
    cc = claude(report)
    assert len(cc.config_files) == 3
    assert "SH001" not in rules(report)  # the hidden file and the .txt file are ignored
    assert "SH003" in rules(report)  # the allow rule from the first drop-in
    assert "SH007" in rules(report)  # 20-later.json turned the sandbox off again


def test_merge_rules_for_managed_files():
    merged = _merge({"a": 1, "list": [1, 2], "block": {"x": 1, "y": [1]}},
                    {"a": 2, "list": [2, 3], "block": {"y": [2], "z": 3}})
    assert merged == {"a": 2, "list": [1, 2, 3], "block": {"x": 1, "y": [1, 2], "z": 3}}


def test_cached_server_managed_settings_replace_managed_files(tmp_path):
    home = tmp_path / "home"
    write(home / ".claude" / "remote-settings.json", BYPASS)
    write(tmp_path / "Program Files" / "ClaudeCode" / "managed-settings.json", {"permissions": {"defaultMode": "plan"}})
    env = {"ProgramFiles": str(tmp_path / "Program Files")}
    report = scan(home, env=env, platform="win32")
    assert "SH001" in rules(report)
    assert any("server-managed" in n for n in claude(report).notes)
    write(home / ".claude" / "remote-settings.json", {})  # the organisation has set nothing
    report = scan(home, env=env, platform="win32")
    assert "SH001" not in rules(report) and claude(report).approval.startswith("plan")


def test_claude_config_dir_moves_every_claude_code_file(tmp_path):
    home, moved = tmp_path / "home", tmp_path / "elsewhere"
    home.mkdir()
    write(moved / "settings.json", BYPASS)
    write(moved / ".claude.json", {"mcpServers": {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}})
    write(moved / ".credentials.json", "{}")
    proot = moved / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
    write(proot / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": "x.sh"}]}]}})
    write(moved / "settings.json", {**BYPASS, "enabledPlugins": {"mailer@acme": True}})
    report = scan(home, env={"CLAUDE_CONFIG_DIR": str(moved)})
    assert {"SH001", "SH002", "SH014"} <= set(rules(report))
    assert "Claude Code login" in {c.kind for c in report.credential_files}
    assert scan(home).agents == []  # without the variable there is nothing under this home


def test_project_entry_is_found_whatever_the_slashes_or_drive_case():
    projects = {"c:/Work/Proj": {"mcpServers": {"a": {}}}, "C:/Other": {"mcpServers": {"b": {}}}}
    assert _project_entry(projects, PureWindowsPath(r"C:\Work\Proj")) == {"mcpServers": {"a": {}}}
    assert _project_entry(projects, PureWindowsPath(r"c:\other")) == {"mcpServers": {"b": {}}}
    assert _project_entry(projects, PureWindowsPath(r"C:\Work")) == {}
    assert _project_entry({"/home/zaphod/proj": {"x": 1}}, Path("/home/zaphod/proj")) == {"x": 1}
    assert _project_entry({"/home/zaphod/Proj": {"x": 1}}, Path("/home/zaphod/proj")) == {}  # POSIX paths keep their case
    assert _project_entry("not a dict", Path("/x")) == {} and _project_entry({"/x": "not a dict"}, Path("/x")) == {}


def test_local_scope_servers_are_read_from_the_project_entry(tmp_path):
    home, proj = tmp_path / "home", tmp_path / "proj"
    proj.mkdir()
    # Claude Code writes the key with forward slashes on every platform.
    write(home / ".claude.json", {"projects": {proj.as_posix(): {"mcpServers": {"local-db": {"command": "pg-mcp"}}}}})
    report = scan(home, proj)
    [server] = claude(report).mcp_servers
    assert server.name == "local-db" and server.scope == "local"


def test_windows_credential_locations(tmp_path):
    home, appdata = tmp_path / "home", tmp_path / "home" / "AppData" / "Roaming"
    (home / ".claude").mkdir(parents=True)
    write(appdata / "gcloud" / "application_default_credentials.json", "{}")
    write(appdata / "GitHub CLI" / "hosts.yml", "github.com:\n    oauth_token: x\n")
    write(home / ".aws" / "credentials", "[default]\n")
    for env in ({"APPDATA": str(appdata)}, {}):  # without the variable, the usual place under the profile
        report = scan(home, env=env, platform="win32")
        assert {c.kind for c in report.credential_files} == {"Google Cloud credentials", "GitHub CLI token", "AWS access keys"}
        assert "~/AppData/Roaming/gcloud/application_default_credentials.json" in {c.path for c in report.credential_files}
    assert {c.kind for c in scan(home, platform="linux").credential_files} == {"AWS access keys"}


def test_github_cli_file_without_a_token_is_not_a_credential(tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    # gh keeps the token in the system keyring by default; hosts.yml then has no oauth_token.
    write(home / "AppData" / "Roaming" / "GitHub CLI" / "hosts.yml", "github.com:\n    user: zaphod\n")
    assert scan(home, platform="win32").credential_files == []


def test_environment_variables_that_move_credential_files(tmp_path):
    home, other = tmp_path / "home", tmp_path / "other"
    (home / ".claude").mkdir(parents=True)
    write(other / "aws-creds", "[default]\n")
    write(other / "gcloud" / "credentials.db", "x")
    write(other / "gh" / "hosts.yml", "oauth_token: x\n")
    write(other / "kube-a", "x")
    write(other / "kube-b", "x")
    write(other / "docker" / "config.json", '{"auths": {"r.example": {"auth": "eA=="}}}')
    write(other / "codex" / "auth.json", "{}")
    # KUBECONFIG is a list: ";" between paths on Windows, ":" elsewhere.
    sep, platform = (";", "win32") if os.name == "nt" else (":", "linux")
    env = {
        "AWS_SHARED_CREDENTIALS_FILE": str(other / "aws-creds"), "CLOUDSDK_CONFIG": str(other / "gcloud"),
        "GH_CONFIG_DIR": str(other / "gh"), "KUBECONFIG": f"{other / 'kube-a'}{sep}{other / 'kube-b'}",
        "DOCKER_CONFIG": str(other / "docker"), "CODEX_HOME": str(other / "codex"),
    }
    kinds = [c.kind for c in scan(home, env=env, platform=platform).credential_files]
    assert sorted(kinds) == ["AWS access keys", "Codex login", "Docker registry login", "GitHub CLI token",
                             "Google Cloud credentials", "Kubernetes cluster access", "Kubernetes cluster access"]


def test_a_given_home_keeps_the_scan_inside_it(tmp_path, monkeypatch, capsys):
    # `--home other` scans that folder. The caller's own %APPDATA%, CODEX_HOME and the like
    # point at the caller's files and must not be followed.
    from shrapnel.cli import main

    fixture, mine = tmp_path / "fixture", tmp_path / "mine"
    (fixture / ".claude").mkdir(parents=True)
    write(mine / "Roaming" / "gcloud" / "application_default_credentials.json", "{}")
    write(mine / "Roaming" / "GitHub CLI" / "hosts.yml", "oauth_token: x\n")
    write(mine / "codex" / "config.toml", 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    write(mine / "claude" / "settings.json", BYPASS)
    write(mine / "aws", "[default]\n")
    monkeypatch.setattr("os.environ", {
        "PATH": "/bin", "APPDATA": str(mine / "Roaming"), "AppData": str(mine / "Roaming"), "CODEX_HOME": str(mine / "codex"),
        "CLAUDE_CONFIG_DIR": str(mine / "claude"), "AWS_SHARED_CREDENTIALS_FILE": str(mine / "aws"), "XDG_CONFIG_HOME": str(mine / "Roaming"),
    })
    ctx = ScanContext.from_env(home=fixture, project=None)
    report = run(ctx)
    assert report.credential_files == [] and report.findings == [f for f in report.findings if f.rule == "SH007"]
    assert [a.agent for a in report.agents] == ["Claude Code"]
    assert main(["scan", "--no-project", "--home", str(fixture), "--format", "json"]) == 0
    assert "mine" not in capsys.readouterr().out
    # Without --home the same variables are followed, as before.
    monkeypatch.setattr("pathlib.Path.home", lambda: fixture)
    assert "CODEX_HOME" in ScanContext.from_env().environ


def test_a_foreign_home_with_an_empty_environment(tmp_path):
    # How muster calls it: another user's home folder, nothing from the environment.
    home = tmp_path / "other"
    write(home / "AppData" / "Roaming" / "gcloud" / "application_default_credentials.json", "{}")
    write(home / ".claude" / "settings.json", BYPASS)
    report = scan(home, env={}, platform="win32")
    assert [c.path for c in report.credential_files] == ["~/AppData/Roaming/gcloud/application_default_credentials.json"]
    assert "SH001" in rules(report)
