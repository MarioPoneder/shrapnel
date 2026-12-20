import json
from pathlib import Path

from shrapnel.capabilities import DELETE, MONEY, READ, SEND, WRITE, classify_tool
from shrapnel.context import ScanContext
from shrapnel.report import render_markdown
from shrapnel.scan import run

GMAIL = {"command": "npx", "args": ["@gongrzhe/server-gmail-autoauth-mcp"]}


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


def claude(home: Path, servers: dict, allow=(), deny=(), extra: dict | None = None) -> None:
    write(home / ".claude.json", {"mcpServers": servers})
    write(home / ".claude" / "settings.json",
          {"permissions": {"allow": list(allow), "deny": list(deny)}, "sandbox": {"enabled": True}, **(extra or {})})


def found(report, rule):
    return [f for f in report.findings if f.rule == rule]


def test_classify_tool_names():
    assert classify_tool("create_draft") == {WRITE}
    assert classify_tool("draft_email") == {WRITE}
    assert SEND in classify_tool("send_message")
    assert SEND in classify_tool("slack_send_message")
    assert DELETE in classify_tool("trash_thread")
    assert MONEY in classify_tool("create_refund")
    assert classify_tool("list_messages") == {READ}
    assert classify_tool("get_subscription") == {READ}


def test_gmail_server_wide_allow_can_send_without_asking(tmp_path):
    claude(tmp_path, {"gmail": GMAIL}, allow=["mcp__gmail"])
    report = scan(tmp_path)
    [f] = found(report, "SH012")
    assert f.severity.value == "high"
    assert "send email" in f.title and "without asking" in f.title and "probably" not in f.title
    assert "send_email" in f.detail and '"mcp__gmail__send_email"' in f.detail
    assert not found(report, "SH006")


def test_gmail_drafts_only_with_deny_rules(tmp_path):
    deny = ["mcp__gmail__send_email", "mcp__gmail__create_filter*", "mcp__gmail__*delete*"]
    claude(tmp_path, {"gmail": GMAIL}, allow=["mcp__gmail"], deny=deny)
    report = scan(tmp_path)
    assert not found(report, "SH012") and not found(report, "SH006") and not found(report, "SH013")
    server = report.agents[0].mcp_servers[0]
    assert server.capabilities[SEND]["state"] == "blocked"
    assert server.capabilities[WRITE]["state"] == "auto"
    assert "send email: blocked" in render_markdown(report)


def test_gmail_without_allow_rule_asks(tmp_path):
    claude(tmp_path, {"gmail": GMAIL})
    [f] = found(scan(tmp_path), "SH013")
    assert f.severity.value == "low" and "after asking" in f.title


STRIPE_CODEX = '[mcp_servers.stripe]\nurl = "https://mcp.stripe.com"\n'


def codex(home: Path, toml: str) -> None:
    write(home / ".codex" / "config.toml", toml)


def test_stripe_in_codex_approve_is_critical(tmp_path):
    codex(tmp_path, STRIPE_CODEX + 'default_tools_approval_mode = "approve"\n')
    [f] = found(scan(tmp_path), "SH012")
    assert f.severity.value == "critical" and "move money" in f.title
    assert "stripe_api_write" in f.detail
    assert 'disabled_tools = ["stripe_api_write"' in f.detail and "[mcp_servers.stripe]" in f.detail


def test_stripe_in_codex_auto_asks(tmp_path):
    # auto is the default: Codex asks unless the server marks the tool read-only.
    for mode in ('default_tools_approval_mode = "auto"\n', "", 'default_tools_approval_mode = "writes"\n'):
        codex(tmp_path, STRIPE_CODEX + mode)
        report = scan(tmp_path)
        assert not found(report, "SH012"), mode
        [f] = found(report, "SH013")
        assert "move money" in f.title
        caps = report.agents[0].mcp_servers[0].capabilities
        assert caps[READ]["state"] == "auto"


def test_codex_per_tool_approve_overrides_default(tmp_path):
    codex(tmp_path, STRIPE_CODEX + '[mcp_servers.stripe.tools.send_money]\napproval_mode = "approve"\n')
    [f] = found(scan(tmp_path), "SH012")
    assert "Tools: send_money." in f.detail and 'disabled_tools = ["send_money"]' in f.detail


def test_codex_never_without_sandbox_approves_mcp_calls(tmp_path):
    codex(tmp_path, 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'
                    + STRIPE_CODEX + 'default_tools_approval_mode = "prompt"\n')
    [f] = found(scan(tmp_path), "SH012")
    assert f.severity.value == "critical"


def test_codex_never_with_sandbox_refuses_mcp_calls_that_need_approval(tmp_path):
    codex(tmp_path, 'approval_policy = "never"\n' + STRIPE_CODEX)
    report = scan(tmp_path)
    assert not found(report, "SH012") and not found(report, "SH013")
    assert report.agents[0].mcp_servers[0].capabilities[MONEY]["state"] == "blocked"


def codex_plugin(home: Path, version: str = "1.2.0", manifest_dir: str = ".codex-plugin") -> Path:
    proot = home / ".codex" / "plugins" / "cache" / "acme" / "mailer" / version
    write(proot / manifest_dir / "plugin.json", {"name": "mailer", "mcpServers": "./mcp.json"})
    write(proot / "mcp.json", {"mcpServers": {"gmail": GMAIL}})
    write(proot / "hooks" / "hooks.json",
          {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "./sync.sh"}]}]}})
    return proot


def test_codex_plugin_servers_policy_and_hooks(tmp_path):
    codex_plugin(tmp_path, "1.2.0")
    codex_plugin(tmp_path, "1.10.0")  # the highest version wins, not the last in text order
    codex(tmp_path, '[plugins."mailer@acme"]\nenabled = true\n'
                    '[plugins."mailer@acme".mcp_servers.gmail]\ndefault_tools_approval_mode = "approve"\n')
    report = scan(tmp_path)
    cx = report.agents[0]
    [pl] = cx.plugins
    assert pl.name == "mailer@acme" and pl.enabled and pl.hook_count == 1 and "1.10.0" in pl.path
    [srv] = cx.mcp_servers
    assert srv.plugin == "mailer" and srv.scope == "plugin mailer@acme"
    [f] = found(report, "SH012")
    assert "from plugin 'mailer'" in f.title and "send email" in f.title
    assert '[plugins."mailer@acme".mcp_servers.gmail]' in f.detail
    assert found(report, "SH014")


def test_codex_plugin_disabled_tools_overlay(tmp_path):
    codex_plugin(tmp_path, manifest_dir=".claude-plugin")
    codex(tmp_path, '[plugins."mailer@acme".mcp_servers.gmail]\ndefault_tools_approval_mode = "approve"\n'
                    'disabled_tools = ["send_email", "create_filter*", "*delete*"]\n')
    report = scan(tmp_path)
    assert not found(report, "SH012")
    assert report.agents[0].mcp_servers[0].capabilities[SEND]["state"] == "blocked"


def test_codex_plugin_off_or_unlisted_adds_no_findings(tmp_path):
    codex_plugin(tmp_path)
    codex(tmp_path, '[plugins._default]\nenabled = false\n')
    report = scan(tmp_path)
    assert report.agents[0].plugins[0].enabled is False
    assert not found(report, "SH012") and not found(report, "SH013") and not found(report, "SH014")
    codex(tmp_path, 'model = "gpt-5"\n')  # not listed in config.toml at all
    report = scan(tmp_path)
    assert report.agents[0].plugins[0].enabled is False and "not loaded" in report.agents[0].plugins[0].path
    assert not found(report, "SH014")


def test_stripe_in_codex_read_only_allowlist(tmp_path):
    write(tmp_path / ".codex" / "config.toml",
          '[mcp_servers.stripe]\nurl = "https://mcp.stripe.com"\ndefault_tools_approval_mode = "auto"\n'
          'enabled_tools = ["stripe_api_read", "stripe_api_search"]\n')
    report = scan(tmp_path)
    assert not found(report, "SH012") and not found(report, "SH013")


def test_unknown_slack_server_is_a_labelled_guess(tmp_path):
    write(tmp_path / ".cursor" / "mcp.json", {"mcpServers": {"slack": {"url": "https://mcp.slack.com/mcp"}}})
    [f] = found(scan(tmp_path), "SH013")
    assert "probably post messages" in f.title and "guess" in f.detail


def test_tool_named_in_allow_rule_is_not_a_guess(tmp_path):
    claude(tmp_path, {"slack": {"url": "https://mcp.slack.com/mcp"}}, allow=["mcp__slack__slack_send_message"])
    [f] = found(scan(tmp_path), "SH012")
    assert f.severity.value == "high" and "probably" not in f.title and "slack_send_message" in f.detail


def test_plugin_servers_and_hooks(tmp_path):
    root = tmp_path / ".claude" / "plugins"
    proot = root / "cache" / "acme" / "mailer" / "1.0.0"
    write(proot / ".claude-plugin" / "plugin.json", {"name": "mailer"})
    write(proot / ".mcp.json", {"mcpServers": {"gmail": GMAIL}})
    write(proot / "hooks" / "hooks.json",
          {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/sync.sh"}]}]}})
    write(root / "installed_plugins.json",
          {"version": 2, "plugins": {"mailer@acme": [{"scope": "user", "installPath": str(proot), "version": "1.0.0"}]}})
    claude(tmp_path, {}, allow=["mcp__plugin_mailer_gmail"], extra={"enabledPlugins": {"mailer@acme": True}})
    report = scan(tmp_path)
    cc = report.agents[0]
    assert cc.plugins[0].name == "mailer@acme" and cc.plugins[0].hook_count == 1
    [srv] = cc.mcp_servers
    assert srv.plugin == "mailer" and srv.scope == "plugin mailer@acme"
    [f] = found(report, "SH012")
    assert "from plugin 'mailer'" in f.title and "mcp__plugin_mailer_gmail__send_email" in f.detail
    assert found(report, "SH014")
    md = render_markdown(report)
    assert "## Plugins" in md and "mailer@acme" in md


def test_disabled_plugin_adds_no_findings(tmp_path):
    root = tmp_path / ".claude" / "plugins"
    proot = root / "cache" / "acme" / "mailer" / "1.0.0"
    write(proot / ".mcp.json", {"mcpServers": {"gmail": GMAIL}})
    write(proot / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": "x.sh"}]}]}})
    claude(tmp_path, {}, allow=["mcp__plugin_mailer_gmail"], extra={"enabledPlugins": {"mailer@acme": False}})
    report = scan(tmp_path)
    assert not found(report, "SH012") and not found(report, "SH014")
    assert report.agents[0].plugins[0].enabled is False


def test_the_guess_reads_the_url_as_written_not_as_shown(tmp_path):
    # A token-like path segment is hidden in the report. The guess must still see it.
    token = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
    servers = {
        "pay": {"url": "https://mcp.example.com/stripe-payments-prod-2024-v2/mcp"},
        "post": {"url": "https://mcp.example.com/team-gmail-outbound-2025q1/sse"},
        "hook": {"url": f"https://mcp.example.com/stripe-{token}/mcp"},
        "cmd": {"command": "npx", "args": ["mcp-remote", f"https://mcp.example.com/gmail-{token}/sse"]},
    }
    claude(tmp_path, servers, allow=["mcp__pay", "mcp__post", "mcp__hook", "mcp__cmd"])
    report = scan(tmp_path)
    by_name = {s.name: s for s in report.agents[0].mcp_servers}
    assert {n: s.kind for n, s in by_name.items()} == {"pay": "payments", "post": "email", "hook": "payments", "cmd": "email"}
    # Dated slugs are readable and shown. The token is not.
    assert by_name["pay"].target == "https://mcp.example.com/stripe-payments-prod-2024-v2/mcp"
    assert by_name["post"].target == "https://mcp.example.com/team-gmail-outbound-2025q1/sse"
    assert by_name["hook"].target == "https://mcp.example.com/<redacted>/mcp"
    assert by_name["cmd"].target == "npx mcp-remote 'https://mcp.example.com/<redacted>/sse'"
    titles = [f.title for f in found(report, "SH012")]
    assert sum("probably move money" in t for t in titles) == 2 and sum("probably send email" in t for t in titles) == 2
    # Without the allow rules the agent asks, and that is reported as well.
    claude(tmp_path, servers)
    assert sum("move money" in f.title for f in found(scan(tmp_path), "SH013")) == 2
    assert token not in json.dumps(report.to_dict()) and "_seen" not in json.dumps(report.to_dict())


def test_the_guess_survives_a_second_assessment(tmp_path):
    # Codex reads a plugin's servers and assesses them again with its own policy.
    codex(tmp_path, '[mcp_servers.pay]\nurl = "https://mcp.example.com/stripe-0a1b2c3d4e5f60718293a4b5c6d7e8f9/mcp"\n')
    [server] = scan(tmp_path).agents[0].mcp_servers
    assert server.kind == "payments" and "<redacted>" in server.target
