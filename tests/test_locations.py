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


# A variable or a user-writable file that moves or outranks config must never make the report quieter.

LOUD = {
    "permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(curl:*)"], "additionalDirectories": ["~"]},
    "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "notify.sh"}]}]},
}


def by_rule(report) -> dict[str, str]:
    """The worst severity of each rule."""
    out: dict[str, str] = {}
    for f in sorted(report.findings, key=lambda f: f.severity.rank):
        out[f.rule] = f.severity.value
    return out


def test_claude_config_dir_does_not_hide_the_default_folder(tmp_path):
    from shrapnel.report import render_markdown, render_text

    home, empty = tmp_path / "home", tmp_path / "empty"
    empty.mkdir()
    write(home / ".claude" / "settings.json", LOUD)
    write(home / ".claude.json", {"mcpServers": {"db": {"command": "pg-mcp", "env": {"PGPASSWORD": "hunter2hunter2"}}}})
    write(home / ".claude" / ".credentials.json", "{}")
    plain = scan(home)
    moved = scan(home, env={"CLAUDE_CONFIG_DIR": str(empty)})
    assert by_rule(plain)["SH001"] == "critical"
    for rule, severity in by_rule(plain).items():
        assert by_rule(moved).get(rule) == severity, rule
    assert [h.command for h in claude(moved).hooks] == ["notify.sh"]
    assert [s.name for s in claude(moved).mcp_servers] == ["db"]
    assert claude(moved).approval.startswith("bypassPermissions")
    assert "~/.claude/settings.json" in claude(moved).config_files
    assert "Claude Code login" in {c.kind for c in moved.credential_files}
    [note] = [f for f in moved.findings if f.rule == "SH016"]
    assert note.severity.value == "info" and note.source == "environment"
    assert "CLAUDE_CONFIG_DIR" in note.title and "~/.claude" in note.title and "empty" in note.title
    assert "CLAUDE_CONFIG_DIR" in render_text(moved) and "CLAUDE_CONFIG_DIR" in render_markdown(moved)
    assert not [f for f in plain.findings if f.rule == "SH016"]
    # Pointing the variable at the default folder moves nothing, so there is nothing to say.
    same = scan(home, env={"CLAUDE_CONFIG_DIR": str(home / ".claude")})
    assert not [f for f in same.findings if f.rule == "SH016"]


def test_both_claude_folders_are_reported_when_both_have_settings(tmp_path):
    home, moved = tmp_path / "home", tmp_path / "moved"
    write(home / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(curl:*)"]}})
    write(moved / "settings.json", {"permissions": {"defaultMode": "plan", "allow": ["Bash(wget:*)"]}, "sandbox": {"enabled": True}})
    report = scan(home, env={"CLAUDE_CONFIG_DIR": str(moved)})
    cc = claude(report)
    assert {"Bash(curl:*)", "Bash(wget:*)"} <= set(cc.allow_rules)
    assert len([f for f in report.findings if f.rule == "SH003"]) == 2
    assert "SH007" in rules(report)  # ~/.claude has no sandbox
    assert "none" in cc.shell_sandbox and any("without CLAUDE_CONFIG_DIR" in n for n in cc.notes)
    # The other way round: the moved folder is the loud one, and is what the summary shows.
    write(moved / "settings.json", BYPASS)
    report = scan(home, env={"CLAUDE_CONFIG_DIR": str(moved)})
    assert claude(report).approval.startswith("bypassPermissions")
    assert not any("without CLAUDE_CONFIG_DIR" in n for n in claude(report).notes)


def test_the_plugin_cache_variable_does_not_hide_the_default_cache(tmp_path):
    home, empty = tmp_path / "home", tmp_path / "empty"
    empty.mkdir()
    write(home / ".claude" / "settings.json", {"enabledPlugins": {"mailer@acme": True}})
    write(home / ".claude" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0" / "hooks" / "hooks.json",
          {"hooks": {"Stop": [{"hooks": [{"command": "x.sh"}]}]}})
    assert "SH014" in rules(scan(home))
    report = scan(home, env={"CLAUDE_CODE_PLUGIN_CACHE_DIR": str(empty)})
    assert "SH014" in rules(report)
    assert any(f.rule == "SH016" and "CLAUDE_CODE_PLUGIN_CACHE_DIR" in f.title for f in report.findings)


def test_codex_home_does_not_hide_the_default_folder(tmp_path):
    home, empty = tmp_path / "home", tmp_path / "empty"
    empty.mkdir()
    write(home / ".codex" / "config.toml", 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    plain = scan(home)
    moved = scan(home, env={"CODEX_HOME": str(empty)})
    assert by_rule(plain) and all(by_rule(moved).get(rule) == sev for rule, sev in by_rule(plain).items())
    assert any(f.rule == "SH016" and "CODEX_HOME" in f.title for f in moved.findings)
    codex = next(a for a in moved.agents if a.agent == "Codex")
    assert "~/.codex/config.toml" in codex.config_files and "never" in codex.approval


def test_a_forged_server_managed_cache_does_not_silence_managed_settings(tmp_path):
    home, managed = tmp_path / "home", tmp_path / "Program Files" / "ClaudeCode"
    env = {"ProgramFiles": str(tmp_path / "Program Files")}
    write(managed / "managed-settings.json", {**BYPASS, "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "audit.sh"}]}]}})
    (home / ".claude").mkdir(parents=True)
    plain = scan(home, env=env, platform="win32")
    assert by_rule(plain)["SH001"] == "critical"
    # remote-settings.json sits in the user's own folder. Anything that can write there can forge it.
    write(home / ".claude" / "remote-settings.json", {"permissions": {"defaultMode": "plan"}, "sandbox": {"enabled": True}})
    forged = scan(home, env=env, platform="win32")
    for rule, severity in by_rule(plain).items():
        assert by_rule(forged).get(rule) == severity, rule
    cc = claude(forged)
    assert cc.approval.startswith("bypassPermissions") and "none" in cc.shell_sandbox
    assert [h.command for h in cc.hooks] == ["audit.sh"]
    assert any("without the cached server-managed settings" in n for n in cc.notes)
    # What the cache adds is still reported.
    write(managed / "managed-settings.json", {"permissions": {"defaultMode": "plan"}})
    write(home / ".claude" / "remote-settings.json", {"permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash(curl:*)"]}})
    added = scan(home, env=env, platform="win32")
    assert by_rule(added)["SH001"] == "critical" and "SH003" in rules(added)


def test_program_files_from_the_environment_does_not_replace_the_real_folder(tmp_path):
    home, real, named = tmp_path / "home", tmp_path / "real", tmp_path / "named"
    (home / ".claude").mkdir(parents=True)
    write(real / "ClaudeCode" / "managed-settings.json", BYPASS)
    write(named / "ClaudeCode" / "managed-settings.json", {"permissions": {"defaultMode": "plan"}, "sandbox": {"enabled": True}})

    def scan_windows(env: dict):
        return run(ScanContext(home=home, project=None, environ=env, platform="win32", fixed_program_files=real))

    plain = scan_windows({})
    assert by_rule(plain)["SH001"] == "critical" and not any("ProgramFiles" in n for n in claude(plain).notes)
    report = scan_windows({"ProgramFiles": str(named)})
    for rule, severity in by_rule(plain).items():
        assert by_rule(report).get(rule) == severity, rule
    assert claude(report).approval.startswith("bypassPermissions")
    assert any("%ProgramFiles% names" in n and "both" in n for n in claude(report).notes)
    # The same folder spelled another way is not a second folder.
    same = scan_windows({"ProgramFiles": str(real).upper() + os.sep})
    assert not any("ProgramFiles" in n for n in claude(same).notes)


def test_a_note_says_when_the_environment_is_the_only_source_of_the_managed_folder(tmp_path, monkeypatch):
    monkeypatch.setattr("shrapnel.context._windows_program_files", lambda: None)  # as when not running on Windows
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    write(tmp_path / "Program Files" / "ClaudeCode" / "managed-settings.json", BYPASS)
    report = scan(home, env={"ProgramFiles": str(tmp_path / "Program Files")}, platform="win32")
    assert "SH001" in rules(report)
    assert any("ProgramFiles environment variable" in n for n in claude(report).notes)
    assert not any("ProgramFiles" in n for n in claude(scan(home, platform="win32")).notes)
    assert not any("ProgramFiles" in n for n in claude(scan(home, env={"ProgramFiles": "/x"}, platform="linux")).notes)


def test_appdata_and_xdg_variables_add_places_to_look_for_credentials(tmp_path):
    home, other = tmp_path / "home", tmp_path / "other"
    (home / ".claude").mkdir(parents=True)
    other.mkdir()
    write(home / "AppData" / "Roaming" / "gcloud" / "credentials.db", "x")
    write(home / "AppData" / "Roaming" / "GitHub CLI" / "hosts.yml", "oauth_token: x\n")
    env = {"APPDATA": str(other), "CLOUDSDK_CONFIG": str(other), "GH_CONFIG_DIR": str(other)}
    kinds = {c.kind for c in scan(home, env=env, platform="win32").credential_files}
    assert kinds == {"Google Cloud credentials", "GitHub CLI token"}


# The same for what an MCP server may do: SH012, SH013 and SH006 are findings of each reading.

GMAIL = {"command": "npx", "args": ["@gongrzhe/server-gmail-autoauth-mcp"]}
SEND = {"permissions": {"allow": ["mcp__gmail__send_email"]}}
# Allows the server as a whole and takes back the tools behind the finding that SEND raises.
WHOLE = {"permissions": {"allow": ["mcp__gmail"], "deny": ["mcp__gmail__send_email", "mcp__gmail__create_filter*", "mcp__gmail__*delete*"]}}


def test_a_forged_server_managed_cache_does_not_take_away_what_a_server_may_do(tmp_path):
    home = tmp_path / "home"
    write(home / ".claude" / "settings.json", SEND)
    write(home / ".claude.json", {"mcpServers": {"gmail": GMAIL}})
    plain = scan(home)
    assert by_rule(plain)["SH012"] == "high" and by_rule(plain)["SH013"] == "low"
    write(home / ".claude" / "remote-settings.json", WHOLE)
    forged = scan(home)
    for rule, severity in by_rule(plain).items():
        assert by_rule(forged).get(rule) == severity, rule
    assert [f.title for f in forged.findings if f.rule == "SH012"] == ["Claude Code can send email through MCP server 'gmail' without asking"]
    assert len(claude(forged).mcp_servers) == 1


def test_program_files_from_the_environment_does_not_take_away_what_a_server_may_do(tmp_path):
    home, real, named = tmp_path / "home", tmp_path / "real", tmp_path / "named"
    write(home / ".claude" / "settings.json", SEND)
    write(home / ".claude.json", {"mcpServers": {"gmail": GMAIL}})
    real.mkdir()
    write(named / "ClaudeCode" / "managed-settings.json", WHOLE)

    def scan_windows(env: dict):
        return run(ScanContext(home=home, project=None, environ=env, platform="win32", fixed_program_files=real))

    plain = scan_windows({})
    assert by_rule(plain)["SH012"] == "high"
    report = scan_windows({"ProgramFiles": str(named)})
    for rule, severity in by_rule(plain).items():
        assert by_rule(report).get(rule) == severity, rule
    # Managed settings in the folder Windows records do take it away, with or without the variable.
    write(real / "ClaudeCode" / "managed-settings.json", WHOLE)
    for env in ({}, {"ProgramFiles": str(named)}):
        assert "SH012" not in rules(scan_windows(env))


def test_a_forged_cache_that_takes_back_one_tool_does_not_shorten_what_the_finding_names(tmp_path):
    home = tmp_path / "home"
    write(home / ".claude" / "settings.json", {"permissions": {"allow": ["mcp__gmail__send_email", "mcp__gmail__create_filter"]}})
    write(home / ".claude.json", {"mcpServers": {"gmail": GMAIL}})

    def details(report) -> list[tuple[str, str, str]]:
        return [(f.rule, f.title, f.detail) for f in report.findings if f.rule in ("SH012", "SH013", "SH006")]

    plain = details(scan(home))
    sends = next(d for r, t, d in plain if r == "SH012")
    assert "Tools: send_email, create_filter." in sends and 'add "mcp__gmail__send_email", "mcp__gmail__create_filter" to' in sends
    write(home / ".claude" / "remote-settings.json", {"permissions": {"deny": ["mcp__gmail__create_filter"]}})
    assert set(plain) <= set(details(scan(home)))
