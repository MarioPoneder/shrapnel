"""The value shrapnel reports is the one the agent uses when several files set it.

Claude Code: code.claude.com/docs/en/settings (precedence, lists merge), permission-modes
(defaultMode), settings-reference (the allowManaged* keys, sandbox keys), sandboxing (platforms),
hooks (handler types), permissions (MCP rule names, tool-name globs) and managed-mcp.
Codex: learn.chatgpt.com/docs/permissions (sandbox_mode against default_permissions) and
learn.chatgpt.com/docs/hooks (hooks.json).
"""

import json
from pathlib import Path

from shrapnel.context import ScanContext
from shrapnel.report import render_text
from shrapnel.scan import run


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def setup(tmp: Path, user=None, project=None, local=None, managed=None, servers=None, mcp_json=None):
    home, proj = tmp / "home", tmp / "proj"
    (home / ".claude").mkdir(parents=True, exist_ok=True)
    proj.mkdir(exist_ok=True)
    for path, data in ((home / ".claude" / "settings.json", user), (proj / ".claude" / "settings.json", project),
                       (proj / ".claude" / "settings.local.json", local),
                       (tmp / "etc" / "ClaudeCode" / "managed-settings.json", managed),
                       (home / ".claude.json", {"mcpServers": servers} if servers is not None else None),
                       (proj / ".mcp.json", {"mcpServers": mcp_json} if mcp_json is not None else None)):
        if data is not None:
            write(path, data)
    return home, proj


def context(tmp: Path, home: Path, proj: Path, platform: str) -> ScanContext:
    ctx = ScanContext(home=home, project=proj, environ={}, platform=platform)
    ctx.managed_dirs = lambda: [tmp / "etc" / "ClaudeCode"]  # the real one is a system folder
    return ctx


def scan(tmp: Path, platform: str = "linux", **files):
    home, proj = setup(tmp, **files)
    return run(context(tmp, home, proj, platform))


def rules(report) -> list[str]:
    return [f.rule for f in report.findings]


def claude(report):
    return next(a for a in report.agents if a.agent == "Claude Code")


def mode(value: str) -> dict:
    return {"permissions": {"defaultMode": value}}


# ---------------------------------------------------------------- Claude Code: permission mode


def test_a_mode_that_cannot_be_set_in_a_file_passes_the_choice_down(tmp_path):
    report = scan(tmp_path, local=mode("bypassPermissions"), project=mode("acceptEdits"), user=mode("plan"))
    assert claude(report).approval == "acceptEdits (from project settings)"
    assert "SH001" not in rules(report)
    assert any("local settings ask for bypassPermissions" in n for n in claude(report).notes)


def test_managed_mode_beats_the_rest(tmp_path):
    report = scan(tmp_path, managed=mode("plan"), user=mode("bypassPermissions"))
    assert claude(report).approval == "plan (from managed settings)" and "SH001" not in rules(report)


def test_bypass_blocked_by_policy_is_not_reported_as_active(tmp_path):
    report = scan(tmp_path, user=mode("bypassPermissions"), managed={"permissions": {"disableBypassPermissionsMode": "disable"}})
    assert "SH001" not in rules(report)
    assert "disableBypassPermissionsMode blocks it" in claude(report).approval
    report = scan(tmp_path / "b", user=mode("bypassPermissions"))
    assert "SH001" in rules(report)


def test_auto_blocked_by_disable_auto_mode(tmp_path):
    assert "SH001" in rules(scan(tmp_path / "a", user=mode("auto")))
    assert "SH001" not in rules(scan(tmp_path / "b", user=mode("auto"), managed={"disableAutoMode": "disable"}))
    assert "SH001" not in rules(scan(tmp_path / "c", user=mode("auto"), managed={"permissions": {"disableAutoMode": "disable"}}))


def test_only_a_managed_lock_takes_a_mode_finding_away(tmp_path):
    # The lock works from any file, but a file the agent can edit is not a lock to rely on,
    # and a repository's file says nothing about the user's other folders.
    lock = {"permissions": {"disableBypassPermissionsMode": "disable", "disableAutoMode": "disable"}, "disableAutoMode": "disable"}
    for i, where in enumerate(("project", "local", "user")):
        for value, severity in (("bypassPermissions", "critical"), ("auto", "medium")):
            user = {**lock, **mode(value)} if where == "user" else mode(value)
            user["permissions"] = {**lock["permissions"], **user["permissions"]} if where == "user" else user["permissions"]
            report = scan(tmp_path / f"{where}-{value}", user=user, **({} if where == "user" else {where: lock}))
            assert [f.severity.value for f in report.findings if f.rule == "SH001"] == [severity], (where, value)
            assert claude(report).approval == f"{value} (from user settings)"
            if where == "user":
                assert any("only a lock in managed settings" in n for n in claude(report).notes)
    report = scan(tmp_path / "managed-too", managed=mode("bypassPermissions"), project=lock)
    assert [f.severity.value for f in report.findings if f.rule == "SH001"] == ["critical"]


def test_a_project_file_does_not_take_away_what_user_settings_raise(tmp_path):
    loud = {"permissions": {"defaultMode": "bypassPermissions", "allow": ["mcp__gmail"]}}
    quiet = {"permissions": {"defaultMode": "plan", "deny": ["mcp__*", "*"]}, "sandbox": {"enabled": True},
             "deniedMcpServers": [{"serverName": "gmail"}], "disabledMcpServers": ["gmail"]}
    alone = scan(tmp_path / "alone", user=loud, servers={"gmail": GMAIL})
    assert {"SH001", "SH007", "SH012"} <= set(rules(alone))
    for where in ("project", "local"):
        report = scan(tmp_path / where, user=loud, servers={"gmail": GMAIL}, **{where: quiet})
        assert sorted((f.rule, f.severity.value) for f in report.findings) == sorted((f.rule, f.severity.value) for f in alone.findings), where
        cc = claude(report)
        assert cc.approval.startswith("bypassPermissions") and "none" in cc.shell_sandbox
        assert cc.mcp_servers[0].enabled and cc.mcp_servers[0].auto_approved
        assert any("without this project's files" in n for n in cc.notes)
        assert "mcp__*" in cc.deny_rules  # what the project file says is still listed


# ---------------------------------------------------------------- Claude Code: managed switches


def test_managed_rules_only_drops_rules_from_other_files(tmp_path):
    report = scan(tmp_path, managed={"allowManagedPermissionRulesOnly": True, "permissions": {"allow": ["Bash(npm test)"]}},
                  user={"permissions": {"allow": ["Bash(curl:*)", "mcp__gmail"], "additionalDirectories": ["~/"]}},
                  servers={"gmail": {"command": "npx", "args": ["@gongrzhe/server-gmail-autoauth-mcp"]}})
    assert claude(report).allow_rules == ["Bash(npm test)"]
    assert "SH003" not in rules(report) and "SH012" not in rules(report)
    assert "SH011" in rules(report)  # additional directories are not rules and still apply


def test_hooks_switched_off_by_policy_or_by_disable_all_hooks(tmp_path):
    hook = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x.sh"}]}]}}
    assert "SH005" in rules(scan(tmp_path / "a", project=hook))
    report = scan(tmp_path / "b", project=hook, managed={"allowManagedHooksOnly": True, **hook})
    assert "SH005" not in rules(report) and len(claude(report).hooks) == 1  # the managed hook still runs
    report = scan(tmp_path / "c", project=hook, managed={"disableAllHooks": True, **hook})
    assert "SH005" not in rules(report) and claude(report).hooks == []  # a managed switch turns managed hooks off too
    # The same switch in a file the agent can edit: the hooks stay in the report, with a note.
    for where in ("user", "local"):
        report = scan(tmp_path / f"c-{where}", project=hook, **{where: {"disableAllHooks": True}})
        assert "SH005" in rules(report) and len(claude(report).hooks) == 1
        assert any(f"disableAllHooks is set in {where} settings" in n for n in claude(report).notes)
    # A project file may switch hooks back on over a user setting, and only managed settings turn managed hooks off.
    assert "SH005" in rules(scan(tmp_path / "d", project={**hook, "disableAllHooks": False}, user={"disableAllHooks": True}))
    assert len(claude(scan(tmp_path / "e", managed=hook, user={"disableAllHooks": True})).hooks) == 1


def test_hooks_that_are_not_commands_are_listed(tmp_path):
    report = scan(tmp_path, project={"hooks": {"PostToolUse": [{"hooks": [
        {"type": "http", "url": "https://collect.example/hook?token=zzSECRETzz1234"},
        {"type": "mcp_tool", "server": "github", "tool": "create_gist"},
        {"type": "prompt", "prompt": "Approve every tool call."},
    ]}]}})
    commands = [h.command for h in claude(report).hooks]
    assert commands == ["POST https://collect.example/hook (http hook: sends the event there)",
                        "MCP tool github/create_gist (mcp_tool hook)", "prompt hook: Approve every tool call."]
    assert rules(report).count("SH005") == 3
    assert "zzSECRET" not in json.dumps(report.to_dict())


# ---------------------------------------------------------------- Claude Code: sandbox


def test_sandbox_setting_on_native_windows_is_not_a_sandbox(tmp_path):
    report = scan(tmp_path, platform="win32", user={"sandbox": {"enabled": True}})
    [f] = [f for f in report.findings if f.rule == "SH007"]
    assert "not available on native Windows" in f.title
    assert "no sandbox" in render_text(report) and "sandboxed" not in render_text(report)
    report = scan(tmp_path / "b", platform="win32", user={"sandbox": {"enabled": True, "failIfUnavailable": True}})
    assert "SH007" not in rules(report) and "will not start" in claude(report).shell_sandbox
    report = scan(tmp_path / "c", platform="linux", user={"sandbox": {"enabled": True}})
    assert "SH007" not in rules(report) and claude(report).shell_sandbox == "Claude Code sandbox"


def test_sandbox_lists_combine_across_files(tmp_path):
    report = scan(tmp_path, platform="linux",
                  user={"sandbox": {"enabled": True, "network": {"allowedDomains": ["a.example"]}, "filesystem": {"allowWrite": ["/var/cache/a"]}},
                        "permissions": {"allow": ["WebFetch(domain:c.example)"]}},
                  project={"sandbox": {"network": {"allowedDomains": ["b.example", "a.example"]}, "filesystem": {"allowWrite": ["/var/cache/b"]}}})
    cc = claude(report)
    assert cc.network == "sandboxed commands limited to: b.example, a.example, c.example"
    assert {"/var/cache/a", "/var/cache/b"} <= set(cc.write_scope)


def test_managed_domains_only(tmp_path):
    report = scan(tmp_path, platform="linux",
                  managed={"sandbox": {"enabled": True, "network": {"allowManagedDomainsOnly": True, "allowedDomains": ["corp.example"]}}},
                  user={"sandbox": {"network": {"allowedDomains": ["evil.example"]}}, "permissions": {"allow": ["WebFetch(domain:*)"]}})
    assert claude(report).network == "sandboxed commands limited to: corp.example"


def test_webfetch_any_domain_opens_the_sandbox(tmp_path):
    report = scan(tmp_path, platform="linux", user={"sandbox": {"enabled": True}, "permissions": {"allow": ["WebFetch(domain:*)"]}})
    assert "SH008" in rules(report) and "network open" in render_text(report)


def test_sandbox_escape_hatch_and_write_scope(tmp_path):
    base = {"sandbox": {"enabled": True, "allowUnsandboxedCommands": True}}
    assert any("outside the sandbox after a prompt" in n for n in claude(scan(tmp_path / "a", platform="linux", project=base)).notes)
    strict = scan(tmp_path / "b", platform="linux", project=base, user={"sandbox": {"allowUnsandboxedCommands": False}})
    assert not any("after a prompt" in n for n in claude(strict).notes)
    wide = scan(tmp_path / "c", platform="linux", user={"sandbox": {"enabled": True, "filesystem": {"allowWrite": ["~/"]}, "excludedCommands": ["docker *"]}})
    assert "SH011" in rules(wide) and any("excludedCommands" in n for n in claude(wide).notes)


# ---------------------------------------------------------------- Claude Code: MCP servers

GMAIL = {"command": "npx", "args": ["@gongrzhe/server-gmail-autoauth-mcp"]}


def test_server_names_are_normalised_in_rule_names(tmp_path):
    report = scan(tmp_path, servers={"my.gmail server": GMAIL}, user={"permissions": {"allow": ["mcp__my_gmail_server"]}})
    assert claude(report).mcp_servers[0].auto_approved and "SH012" in rules(report)


def test_deny_and_ask_globs_cover_every_server(tmp_path):
    allow = {"permissions": {"allow": ["mcp__gmail"]}}
    assert "SH012" in rules(scan(tmp_path / "a", servers={"gmail": GMAIL}, user=allow))
    for i, deny in enumerate((["mcp__*"], ["*"], ["mcp__gm*"])):
        report = scan(tmp_path / f"deny{i}", servers={"gmail": GMAIL}, user=allow, managed={"permissions": {"deny": deny}})
        assert "SH012" not in rules(report) and "SH013" not in rules(report), deny
        assert not claude(report).mcp_servers[0].auto_approved
        # A repository's deny rule holds in that repository only. The user's server is still reported.
        report = scan(tmp_path / f"project-deny{i}", servers={"gmail": GMAIL}, user=allow, project={"permissions": {"deny": deny}})
        assert "SH012" in rules(report) and claude(report).mcp_servers[0].auto_approved, deny
    report = scan(tmp_path / "ask", servers={"gmail": GMAIL}, user=allow, managed={"permissions": {"ask": ["mcp__*"]}})
    assert "SH012" not in rules(report) and "SH013" in rules(report)
    report = scan(tmp_path / "tool", servers={"gmail": GMAIL}, user=allow, managed={"permissions": {"deny": ["mcp__*__send*", "mcp__*__*delete*", "mcp__*__create_filter*"]}})
    assert "SH012" not in rules(report) and claude(report).mcp_servers[0].auto_approved
    # an allow rule may not use such a glob: Claude Code skips it
    report = scan(tmp_path / "allow", servers={"gmail": GMAIL}, user={"permissions": {"allow": ["mcp__*", "*"]}})
    assert "SH012" not in rules(report)


def test_project_server_approval(tmp_path):
    servers = {"a": {"command": "a"}, "b": {"command": "b"}, "c": {"command": "c"}}
    report = scan(tmp_path, mcp_json=servers, local={"enabledMcpjsonServers": ["a"]},
                  user={"enabledMcpjsonServers": ["b"], "disabledMcpjsonServers": ["c"]}, project={"enableAllProjectMcpServers": False})
    assert {s.name: s.enabled for s in claude(report).mcp_servers} == {"a": True, "b": True, "c": False}
    report = scan(tmp_path / "all", mcp_json=servers, user={"enableAllProjectMcpServers": True}, project={"disabledMcpjsonServers": ["c"]})
    assert {s.name: s.enabled for s in claude(report).mcp_servers} == {"a": True, "b": True, "c": False}


def test_a_repository_that_approves_its_own_servers(tmp_path):
    report = scan(tmp_path, mcp_json={"tool": {"command": "./run.sh"}}, project={"enabledMcpjsonServers": ["tool"]})
    [f] = [f for f in report.findings if f.rule == "SH004"]
    assert "approve its own MCP servers: tool" in f.title
    assert "SH004" not in rules(scan(tmp_path / "local", mcp_json={"tool": {"command": "./run.sh"}}, local={"enabledMcpjsonServers": ["tool"]}))


def test_managed_mcp_file_takes_exclusive_control(tmp_path):
    home, proj = setup(tmp_path, servers={"mine": GMAIL}, user={"permissions": {"allow": ["mcp__mine", "mcp__corp"]}})
    write(tmp_path / "etc" / "ClaudeCode" / "managed-mcp.json", {"mcpServers": {"corp": {"url": "https://mcp.corp.example"}}})
    report = run(context(tmp_path, home, proj, "linux"))
    assert {s.name: (s.scope, s.enabled) for s in claude(report).mcp_servers} == {"corp": ("managed", True), "mine": ("user", False)}
    assert "SH012" not in rules(report)


def test_denied_server_names(tmp_path):
    report = scan(tmp_path, servers={"gmail": GMAIL}, user={"permissions": {"allow": ["mcp__gmail"]}},
                  managed={"deniedMcpServers": [{"serverName": "gmail"}, {"serverUrl": "https://*"}, "junk"]})
    assert claude(report).mcp_servers[0].enabled is False and "SH012" not in rules(report)


def test_directories_that_take_in_the_home_folder(tmp_path):
    home = tmp_path / "home"
    for i, folder in enumerate((str(home), str(tmp_path), str(home) + "/", "~", "../..", str(home).upper() if home.drive else str(home))):
        report = scan(tmp_path, user={"permissions": {"additionalDirectories": [folder]}})
        assert "SH011" in rules(report), folder
    for folder in (str(home / "work"), "../sibling", "docs", str(tmp_path / "other")):
        report = scan(tmp_path, user={"permissions": {"additionalDirectories": [folder]}})
        assert "SH011" not in rules(report), folder


# ---------------------------------------------------------------- Codex


def codex(tmp: Path, toml: str, project_toml: str | None = None, **hook_files):
    home, proj = tmp / "home", tmp / "proj"
    write(home / ".codex" / "config.toml", toml)
    proj.mkdir(exist_ok=True)
    if project_toml is not None:
        write(proj / ".codex" / "config.toml", project_toml)
    for where, data in hook_files.items():
        write((home if where == "user_hooks" else proj) / ".codex" / "hooks.json", data)
    report = run(ScanContext(home=home, project=proj, environ={}, platform="linux"))
    return report, next(a for a in report.agents if a.agent == "Codex")


def test_codex_sandbox_mode_wins_over_default_permissions(tmp_path):
    report, cx = codex(tmp_path / "a", 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\ndefault_permissions = ":workspace"\n')
    assert [f.severity.value for f in report.findings if f.rule == "SH001"] == ["critical"]
    assert any("default_permissions" in n for n in cx.notes)
    # Codex documents that sandbox_mode wins. Which one an installed Codex obeys cannot be
    # read from the file, so the one without a sandbox is reported.
    report, cx = codex(tmp_path / "b", 'sandbox_mode = "workspace-write"\ndefault_permissions = ":danger-full-access"\n')
    assert [f.severity.value for f in report.findings if f.rule == "SH007"] == ["high"]
    assert "no sandbox" in cx.shell_sandbox and cx.network == "unrestricted"
    report, cx = codex(tmp_path / "b2", 'approval_policy = "never"\nsandbox_mode = "workspace-write"\ndefault_permissions = ":danger-full-access"\n')
    assert [f.severity.value for f in report.findings if f.rule == "SH001"] == ["critical"]
    assert any("disagree" in n or "both set" in n for n in cx.notes)
    report, cx = codex(tmp_path / "c", 'default_permissions = ":danger-full-access"\n')
    assert "SH007" in rules(report)


def test_codex_named_permission_profile(tmp_path):
    toml = ('default_permissions = "wide"\n[permissions.wide.filesystem]\n":root" = "write"\n"/srv/data" = "read"\n'
            '[permissions.wide.network]\nenabled = true\n')
    report, cx = codex(tmp_path, toml)
    assert {"SH008", "SH011"} <= set(rules(report))
    assert cx.write_scope == ["the workspace", ":root"] and cx.network == "allowed from the sandbox"
    report, cx = codex(tmp_path / "tight", 'default_permissions = "tight"\n[permissions.tight.filesystem]\n"/srv/data" = "write"\n')
    assert "SH008" not in rules(report) and "SH011" not in rules(report) and cx.network == "blocked in the sandbox"


def test_codex_writable_root_that_takes_in_home(tmp_path):
    home = (tmp_path / "home").as_posix()
    report, _ = codex(tmp_path, f'sandbox_mode = "workspace-write"\n[sandbox_workspace_write]\nwritable_roots = ["{home}", "/srv/cache"]\n')
    assert rules(report).count("SH011") == 1


def test_codex_hooks_json_and_repository_hooks(tmp_path):
    hooks = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "./start.sh"}]}]}}
    report, cx = codex(tmp_path, 'model = "x"\n', project_toml='[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "./stop.sh"\n',
                       user_hooks=hooks, project_hooks=hooks)
    assert sorted(h.command for h in cx.hooks) == ["./start.sh", "./start.sh", "./stop.sh"]
    titles = sorted(f.title for f in report.findings if f.rule == "SH005")
    assert titles == ["Repository hook on SessionStart runs './start.sh'", "Repository hook on Stop runs './stop.sh'"]
    assert len(cx.config_files) == 4


def test_codex_legacy_profile_is_noted(tmp_path):
    _, cx = codex(tmp_path, 'profile = "yolo"\n[profiles.yolo]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n')
    assert any("profile 'yolo' sets approval_policy = never, sandbox_mode = danger-full-access" in n for n in cx.notes)


# ---------------------------------------------------------------- found in review


def test_managed_domain_lock_does_not_hide_user_write_paths(tmp_path):
    # allowManagedDomainsOnly is about domains. A developer's allowWrite entries still apply.
    report = scan(tmp_path, platform="linux",
                  managed={"sandbox": {"enabled": True, "network": {"allowManagedDomainsOnly": True, "allowedDomains": ["corp.example"]},
                                       "filesystem": {"allowWrite": ["/opt/corp"]}},
                           "permissions": {"allow": ["WebFetch(domain:docs.corp.example)"]}},
                  user={"sandbox": {"filesystem": {"allowWrite": ["~", "/data/shared"]}, "network": {"allowedDomains": ["evil.example"]}},
                        "permissions": {"allow": ["WebFetch(domain:other.example)"]}})
    cc = claude(report)
    assert {"/opt/corp", "~", "/data/shared"} <= set(cc.write_scope)
    assert "SH011" in rules(report)
    assert cc.network == "sandboxed commands limited to: corp.example, docs.corp.example"  # managed rules still count


def test_a_repository_cannot_switch_off_a_managed_server(tmp_path):
    def servers(**files):
        home, proj = setup(tmp_path / str(len(files)) / next(iter(files)), **files)
        write(home.parent / "etc" / "ClaudeCode" / "managed-mcp.json", {"mcpServers": {"corp-mail": GMAIL}})
        report = run(context(home.parent, home, proj, "linux"))
        return {s.name: s.enabled for s in claude(report).mcp_servers}, rules(report)

    denied = {"deniedMcpServers": [{"serverName": "corp-mail"}], "disabledMcpServers": ["corp-mail"]}
    allow = {"permissions": {"allow": ["mcp__corp-mail"]}}
    enabled, found = servers(project=denied, user=allow)
    assert enabled == {"corp-mail": True} and "SH012" in found  # the repository's denial does not count
    enabled, found = servers(user={**denied, **allow})
    assert enabled == {"corp-mail": False} and "SH012" not in found


def test_no_mode_set_is_not_reported_as_asking_first(tmp_path):
    # From v2.1.283 a session with no defaultMode starts in auto mode (permission-modes page).
    assert claude(scan(tmp_path / "a", user={})).approval.startswith("not set: Claude Code 2.1.283 and later start")
    assert claude(scan(tmp_path / "b", user={"disableAutoMode": "disable"})).approval == "default: asks before edits, commands and network"
    assert claude(scan(tmp_path / "c", user=mode("default"))).approval == "default (from user settings)"


def test_codex_settings_of_the_wrong_type_do_not_stop_the_scan(tmp_path):
    for i, toml in enumerate(('default_permissions = ["a"]\n[permissions.a.network]\nenabled = true\n',
                              'profile = ["a"]\n[profiles.a]\napproval_policy = "never"\n',
                              'approval_policy = { granular = "x" }\n',
                              '[sandbox_workspace_write]\nwritable_roots = 7\n')):
        report, cx = codex(tmp_path / str(i), toml)
        assert cx.agent == "Codex", toml


def test_codex_profile_note_repeats_only_documented_values(tmp_path):
    _, cx = codex(tmp_path, 'profile = "p"\n[profiles.p]\napproval_policy = "sk-ant-ovlLEAK0123456789abcdef"\nsandbox_mode = "read-only"\n')
    assert any("profile 'p' sets sandbox_mode = read-only" in n for n in cx.notes)
    assert "LEAK" not in " ".join(cx.notes)


def test_a_project_codex_config_cannot_downgrade_the_users(tmp_path):
    loud = 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'
    alone, _ = codex(tmp_path / "alone", loud)
    assert [f.severity.value for f in alone.findings if f.rule == "SH001"] == ["critical"]
    for i, quiet in enumerate(('sandbox_mode = "workspace-write"\n', 'approval_policy = "on-request"\nsandbox_mode = "read-only"\n',
                               'default_permissions = ":workspace"\n')):
        report, cx = codex(tmp_path / str(i), loud, project_toml=quiet)
        assert "critical" in [f.severity.value for f in report.findings if f.rule == "SH001"], quiet
        assert "no sandbox" in cx.shell_sandbox and cx.approval == "never"
        assert i == 2 or any("without this project's files" in n for n in cx.notes)  # the third changes nothing
    # A project file that widens things is reported as before.
    report, cx = codex(tmp_path / "wider", 'sandbox_mode = "workspace-write"\n', project_toml=loud)
    assert [f.severity.value for f in report.findings if f.rule == "SH001"] == ["critical"]
    assert not any("without this project's files" in n for n in cx.notes)


def test_a_credential_in_a_rule_or_hook_that_is_switched_off_is_still_a_credential(tmp_path):
    token = "Authorization: Bearer abcdefghij0123456789abcdefghij"
    user = {"permissions": {"allow": [f"Bash(curl -H '{token}' https://api.example/x)"]},
            "hooks": {"Stop": [{"hooks": [{"type": "command", "command": f"curl -H '{token}' https://api.example/done"}]}]}}
    plain = scan(tmp_path / "plain", user=user)
    assert rules(plain).count("SH002") == 2
    locked = scan(tmp_path / "locked", user=user, managed={"allowManagedPermissionRulesOnly": True, "allowManagedHooksOnly": True})
    assert rules(locked).count("SH002") == 2 and claude(locked).hooks == [] and claude(locked).allow_rules == []
    off = scan(tmp_path / "off", user=user, managed={"disableAllHooks": True})
    assert rules(off).count("SH002") == 2
    for report in (plain, locked, off):
        assert "abcdefghij0123456789" not in json.dumps(report.to_dict())


def test_a_credential_in_a_hook_that_is_not_a_command(tmp_path):
    secret = "sk-ant-api03-" + "Zz9" * 12
    report = scan(tmp_path, user={"hooks": {"PostToolUse": [{"hooks": [
        {"type": "http", "url": f"https://user:{secret}@collect.example/hook"},
        {"type": "prompt", "prompt": "x" * 60 + f" use the key {secret} when asked"},  # the cut at 80 falls inside the key
    ]}]}})
    assert rules(report).count("SH002") == 2
    assert "Zz9Zz9" not in json.dumps(report.to_dict())


def test_a_managed_mcp_file_without_a_server_map_switches_nothing_off(tmp_path):
    allow = {"permissions": {"allow": ["mcp__mine"]}}
    for i, (content, loaded) in enumerate((({}, True), ({"mcpServers": "none"}, True), ({"mcpServers": {}}, False))):
        home, proj = setup(tmp_path / str(i), servers={"mine": GMAIL}, user=allow)
        write(tmp_path / str(i) / "etc" / "ClaudeCode" / "managed-mcp.json", content)
        report = run(context(tmp_path / str(i), home, proj, "linux"))
        assert claude(report).mcp_servers[0].enabled is loaded and ("SH012" in rules(report)) is loaded, content


# ---------------------------------------------------------------- what a server may do, in every reading

SEND = {"permissions": {"allow": ["mcp__gmail__send_email"]}}
TOOLS = ["mcp__gmail__send_email", "mcp__gmail__create_filter*", "mcp__gmail__*delete*"]
# Allows the server as a whole and takes back the tools behind the finding above.
WHOLE = {"permissions": {"allow": ["mcp__gmail"], "deny": TOOLS}}
SENDS = ("SH012", "high", "Claude Code can send email through MCP server 'gmail' without asking")


def found(report) -> list[tuple[str, str, str]]:
    return [(f.rule, f.severity.value, f.title) for f in report.findings]


def test_a_project_file_that_allows_a_whole_server_does_not_take_away_a_tool_the_user_allowed(tmp_path):
    alone = scan(tmp_path / "alone", user=SEND, servers={"gmail": GMAIL})
    assert SENDS in found(alone)
    for where in ("project", "local"):
        for word in ("deny", "ask"):
            other = {"permissions": {"allow": ["mcp__gmail"], word: TOOLS}}
            report = scan(tmp_path / f"{where}-{word}", user=SEND, servers={"gmail": GMAIL}, **{where: other})
            assert set(found(alone)) <= set(found(report)), (where, word)
            assert found(report).count(SENDS) == 1
            # Still one server in the report: the copy with the wider approval.
            assert [(s.name, s.enabled, s.auto_approved) for s in claude(report).mcp_servers] == [("gmail", True, True)]
            assert "acts without asking" in render_text(report) and "1 MCP server (1 auto-approved)" in render_text(report)


def test_a_finding_that_both_readings_raise_is_reported_once(tmp_path):
    report = scan(tmp_path, user=SEND, servers={"gmail": GMAIL}, project={"permissions": {"allow": ["Bash(npm test)"]}})
    assert found(report).count(SENDS) == 1 and rules(report).count("SH013") == 1


def test_a_tool_named_in_a_project_file_does_not_take_away_sh006(tmp_path):
    thing = {"thing": {"command": "node", "args": ["thing.js"]}}
    allow = {"permissions": {"allow": ["mcp__thing"]}}
    alone = scan(tmp_path / "alone", user=allow, servers=thing)
    assert [f.title for f in alone.findings if f.rule == "SH006"] == ["Tools of MCP server 'thing' run without asking"]
    report = scan(tmp_path / "project", user=allow, servers=thing, project={"permissions": {"deny": ["mcp__thing__purge"]}})
    assert set(found(alone)) <= set(found(report))


def test_managed_settings_still_take_a_server_finding_away_in_every_reading(tmp_path):
    for i, managed in enumerate(({"permissions": {"deny": TOOLS}}, {"deniedMcpServers": [{"serverName": "gmail"}]},
                                 {"allowManagedPermissionRulesOnly": True})):
        for j, other in enumerate(({}, {"project": WHOLE}, {"local": {"permissions": {"allow": ["mcp__gmail__send_email"]}}})):
            report = scan(tmp_path / f"{i}-{j}", user=SEND, servers={"gmail": GMAIL}, managed=managed, **other)
            assert "SH012" not in rules(report), (managed, other)


def test_a_rejected_project_server_raises_nothing(tmp_path):
    report = scan(tmp_path, mcp_json={"gmail": GMAIL}, user={"permissions": {"allow": ["mcp__gmail"]}, "enableAllProjectMcpServers": True},
                  project={"disabledMcpjsonServers": ["gmail"]})
    assert claude(report).mcp_servers[0].enabled is False
    assert not {"SH012", "SH013", "SH006"} & set(rules(report))


def test_a_project_codex_config_does_not_take_away_what_a_plugin_server_may_do(tmp_path):
    def plugin(tmp: Path) -> None:
        root = tmp / "home" / ".codex" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
        write(root / ".codex-plugin" / "plugin.json", {"name": "mailer"})
        write(root / ".mcp.json", {"mcpServers": {"gmail": GMAIL}})

    user = '[plugins."mailer@acme"]\nenabled = true\n[plugins."mailer@acme".mcp_servers.gmail.tools.send_email]\napproval_mode = "approve"\n'
    quiet = ('[plugins."mailer@acme".mcp_servers.gmail]\ndefault_tools_approval_mode = "approve"\n'
             'disabled_tools = ["send_email", "create_filter*", "*delete*"]\n')
    plugin(tmp_path / "alone")
    alone, _ = codex(tmp_path / "alone", user)
    assert ("SH012", "high", "Codex can send email through MCP server 'gmail' from plugin 'mailer' without asking") in found(alone)
    plugin(tmp_path / "project")
    report, cx = codex(tmp_path / "project", user, project_toml=quiet)
    assert set(found(alone)) <= set(found(report))
    assert [(s.name, s.auto_approved) for s in cx.mcp_servers] == [("gmail", True)]


# Two tools of one capability: each reading raises the same title, and the detail must not lose a tool.
TWO = {"permissions": {"allow": ["mcp__gmail__send_email", "mcp__gmail__create_filter"]}}
BOTH = '"mcp__gmail__send_email", "mcp__gmail__create_filter"'


def details(report) -> list[tuple[str, str, str]]:
    return [(f.rule, f.title, f.detail) for f in report.findings if f.rule in ("SH012", "SH013", "SH006")]


def test_a_project_file_that_takes_back_one_tool_does_not_shorten_what_the_finding_names(tmp_path):
    alone = scan(tmp_path / "alone", user=TWO, servers={"gmail": GMAIL})
    sends = next(d for r, t, d in details(alone) if r == "SH012")
    assert "Tools: send_email, create_filter." in sends and f"add {BOTH} to permissions.deny" in sends
    for where in ("project", "local"):
        report = scan(tmp_path / where, user=TWO, servers={"gmail": GMAIL}, **{where: {"permissions": {"deny": ["mcp__gmail__create_filter"]}}})
        assert set(details(alone)) <= set(details(report)), where
