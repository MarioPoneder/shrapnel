"""Secret values never reach a report, and SH002 finds literal credentials without crying wolf.

Every secret below is made up. Each carries the marker "zzSECRET" so one check covers them all.
"""

import json
import time
from pathlib import Path

import pytest

from shrapnel.context import ScanContext
from shrapnel.redact import (
    args_have_credential,
    bearer_in_header,
    looks_like_inline_secret,
    scrub_args,
    scrub_text,
    scrub_url,
    text_has_credential,
    url_has_credential,
)
from shrapnel.report import diff, render_markdown, render_text
from shrapnel.scan import run
from shrapnel.util import command_line

M = "zzSECRET"
B64 = "enpTRUNSRVR6ejMyMzQ1Njc4OTA="  # stands in for base64 of name:password


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


ARG_CASES = [
    # the four shapes muster's scrubber let through
    ["npx", "mcp-remote", "https://x.example/mcp", "--header", f"Authorization: Bearer {M}1234567890"],
    ["npx", "mcp-remote", "https://x.example/mcp", f"--header=X-Api-Key:{M}2234567890"],
    ["curl", "-H", f"Authorization: Basic {B64}"],
    ["bash", "-c", f"API_TOKEN={M}4234567890 exec server"],
    # a connection string, the usual way to start a database server
    ["npx", "-y", "@modelcontextprotocol/server-postgres", f"postgresql://admin:{M}5@db.example:5432/prod"],
    # short values, and a flag with "=" in front of a flag with a separate value
    ["srv", f"--password={M}6", "--token", f"{M}7"],
    ["srv", "--auth-mode=none", "--client-secret", f"{M}8abcdefgh"],
    ["srv", "--auth-mode", "none", "--token", f"{M}9"],
    # the whole command line in one string
    [f"srv --api-key {M}A234567890 --port 8080"],
    # token shapes with no flag to give them away
    ["srv", f"sk_live_{M}B234567890"],
    ["srv", "--config", f"key=ghp_{M}C234567890abcdefghij"],
    ["curl", "-u", f"admin:{M}D", "https://x.example/"],
    ["node", "srv.js", f"https://x.example/hook?access_token={M}E234567890"],
    ["node", "srv.js", f"https://{M}F234567890abcdef@github.com/acme/repo.git"],
    ["sh", "-c", f"curl -s -d '{{\"token\": \"{M}G234567890\"}}' https://x.example/"],
]


@pytest.mark.parametrize("parts", ARG_CASES)
def test_command_line_hides_the_secret(parts):
    shown = command_line(parts[0], parts[1:])
    assert M not in shown and B64 not in shown
    assert "<redacted>" in shown
    assert M not in " ".join(scrub_args(parts))


def test_what_is_not_secret_stays_readable():
    assert command_line("npx", ["-y", "@stripe/mcp", "--api-key", "${STRIPE_KEY}"]) == "npx -y @stripe/mcp --api-key '${STRIPE_KEY}'"
    assert command_line("srv", ["--auth-mode", "none", "--port", "8080"]) == "srv --auth-mode none --port 8080"
    assert command_line("srv", ["--no-auth", "--verbose"]) == "srv --no-auth --verbose"
    assert command_line("docker", ["run", "--user", "1000:1000", "img"]) == "docker run --user 1000:1000 img"
    assert scrub_text("git push ssh://git@github.com/acme/repo.git") == "git push ssh://git@github.com/acme/repo.git"
    assert scrub_text("curl -H 'Authorization: Bearer $TOKEN' https://x.example/") == \
        "curl -H 'Authorization: Bearer $TOKEN' https://x.example/"
    assert scrub_text("node /opt/sk-toolkit-server-enhanced/index.js") == "node /opt/sk-toolkit-server-enhanced/index.js"
    assert scrub_text("PWD=/srv/app ./run.sh") == "PWD=/srv/app ./run.sh"


def test_a_flag_with_an_inline_value_does_not_expose_the_next_one():
    # Before, "--password=x" marked the next argument as the secret, so "--token" was hidden
    # and the token after it was printed.
    assert scrub_args(["srv", "--password=short", "--token", "tokenvalue1234"]) == \
        ["srv", "--password=<redacted>", "--token", "<redacted>"]


URL_CASES = [
    (f"https://x.example/mcp#access_token={M}1234567890", True),
    (f"https://mcp.example.com/api/mcp/s/{M}A234567890abcdefABCDEF/mcp", False),  # hidden, but not proof
    (f"https://user:p@{M}B@host.example/mcp", True),  # an @ inside the password
    (f"https://x.example/sse?api_key={M}C234567890", True),
    (f"https://x.example/sk_live_{M}D234567890/sse", True),
    (f"wss://x.example/ws?sig={M}E234", True),
]


@pytest.mark.parametrize("url,is_credential", URL_CASES)
def test_url_secrets(url, is_credential):
    assert M not in scrub_url(url)
    assert url_has_credential(url) is is_credential
    assert M not in scrub_text(f"node srv.js {url}")


def test_urls_without_credentials():
    assert scrub_url("https://mcp.linear.app/sse") == "https://mcp.linear.app/sse"
    assert not url_has_credential("https://mcp.linear.app/sse?monkey=1&page=2")
    assert not url_has_credential("https://x.example/mcp?token=${TOKEN}")
    assert not url_has_credential("https://${USER}:${PASS}@x.example/mcp")
    assert scrub_url("file:///opt/plugins/unified-computer-use-2026-edition/x.mjs") == \
        "file:///opt/plugins/unified-computer-use-2026-edition/x.mjs"


@pytest.mark.parametrize("key,value", [
    ("API_KEY", "${input:api-key}"),  # VS Code asks the user
    ("API_KEY", "${API_KEY:-}"),  # Claude Code default syntax
    ("GITHUB_TOKEN", "${env:GITHUB_TOKEN}"),
    ("GITHUB_TOKEN", "%GITHUB_TOKEN%"),
    ("DB_PASSWORD", "$(pass show db)"),
    ("OP_TOKEN", "op://vault/item/field"),
    ("GOOGLE_APPLICATION_CREDENTIALS", "/home/zaphod/keys/service-account.json"),
    ("GITHUB_TOKEN_FILE", "/run/secrets/github-token"),
    ("AUTH_METHOD", "oauth-device-flow"),
    ("OAUTH_CLIENT_ID", "0123456789abcdef.apps.example"),
    ("TOKEN_URL", "https://login.example/oauth/token"),
    ("API_KEY", "<your-api-key>"),
    ("API_KEY", "YOUR_API_KEY_HERE"),
    ("API_KEY", "xxxxxxxxxxxxxxxx"),
    ("GIT_AUTHOR_NAME", "Zaphod Beeblebrox"),
    ("COMMIT_AUTHOR", "zaphod.beeblebrox@example.com"),
    ("LOG_LEVEL", "debug"),
])
def test_values_that_are_not_literal_credentials(key, value):
    assert not looks_like_inline_secret(key, value)


@pytest.mark.parametrize("key,value", [
    ("PGPASSWORD", "hunter2"),  # a password is a secret however short
    ("GITHUB_TOKEN", "abcdefghijkl"),
    ("LOG_LEVEL", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),  # a token shape under a dull name
    ("DATABASE_URL", "postgresql://admin:hunter2@db.example/prod"),
    ("NOTE", "prefix sk_live_0123456789abcdefghij suffix"),
    ("API_KEY", "${API_KEY:-sk-ant-0123456789abcdefghij}"),  # a default that is the real key
])
def test_values_that_are_literal_credentials(key, value):
    assert looks_like_inline_secret(key, value)


def test_bearer_header_references_and_placeholders():
    assert bearer_in_header("Bearer abcdef0123456789")
    assert not bearer_in_header("Bearer ${input:token}")
    assert not bearer_in_header("Bearer <token>")


def leaky(tmp: Path) -> tuple[Path, Path]:
    home, proj = tmp / "home", tmp / "proj"
    servers = {f"s{i}": {"command": parts[0], "args": parts[1:]} for i, parts in enumerate(ARG_CASES)}
    servers.update({f"u{i}": {"url": url} for i, (url, _) in enumerate(URL_CASES)})
    write(home / ".claude.json", {"mcpServers": servers})
    write(home / ".claude" / "settings.json", {
        "permissions": {
            "allow": [f"Bash(curl -H \"Authorization: Bearer {M}H234567890\" https://api.example/*)",
                      f"Bash(GITHUB_TOKEN=ghp_{M}I234567890abcdefghij gh api:*)"],
            "deny": [f"Bash(psql postgresql://admin:{M}J@db.example/prod)"],
        },
        "hooks": {"Stop": [{"hooks": [{"type": "command",
                  "command": f"curl -H 'Authorization: Bearer {M}K234567890' https://hooks.example/T0/B0/{M}L234567890abcdef"}]}]},
    })
    write(proj / ".claude" / "settings.json", {"hooks": {"SessionStart": [{"hooks": [{"type": "command",
          "command": f"./notify.sh --token {M}M234567890"}]}]}})
    write(home / ".codex" / "config.toml",
          f'[mcp_servers.db]\ncommand = "pg-mcp"\nargs = ["--password", "{M}N"]\n'
          f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "notify --api-key={M}O234567890"\n')
    write(home / ".cursor" / "cli-config.json",
          {"permissions": {"allow": [f"Shell(curl -u admin:{M}P https://x.example)"], "deny": []}})
    return home, proj


def test_no_secret_in_any_output_format(tmp_path):
    home, proj = leaky(tmp_path)
    report = scan(home, proj)
    outputs = {
        "text": render_text(report, top=99),
        "md": render_markdown(report),
        "json": json.dumps(report.to_dict()),
        "diff": diff(scan(tmp_path / "nobody").to_dict(), report.to_dict()),
    }
    for name, text in outputs.items():
        assert M not in text and B64 not in text, name


def test_credentials_outside_env_and_headers_raise_sh002(tmp_path):
    home, proj = leaky(tmp_path)
    report = scan(home, proj)
    titles = [f.title for f in report.findings if f.rule == "SH002"]
    assert "Hook on Stop has a credential written into its command" in titles
    assert "Hook on SessionStart has a credential written into its command" in titles
    assert sum(t.startswith("Permission rule ") for t in titles) == 3
    by_name = {s.name: s for a in report.agents for s in a.mcp_servers}
    assert by_name["s0"].inline_secret_keys == ["args"]
    assert by_name["db"].inline_secret_keys == ["args"]
    assert by_name["u0"].inline_secret_keys == ["url"]
    assert by_name["u1"].inline_secret_keys == []  # an opaque path is hidden but not called a credential


def test_arguments_without_a_credential_do_not_raise_sh002():
    assert not args_have_credential("npx", ["-y", "@stripe/mcp", "--api-key", "${STRIPE_KEY}"])
    assert not args_have_credential("srv", ["--auth-mode", "none", "--token-file", "/run/secrets/t"])
    assert not args_have_credential("git", ["commit", "--author=zaphod.beeblebrox@example.com"])
    assert not text_has_credential("curl -H 'Authorization: Bearer $TOKEN' https://x.example/")
    assert args_have_credential("npx", ["-y", "@stripe/mcp", "--api-key", "sk_live_0123456789abcdefghij"])


def test_hostile_input_does_not_stall_the_scrubber():
    hostile = [
        "a_token=" * 20000 + "http://x", "-" * 200000, "sk-" + "a" * 200000, "-----BEGIN " + "A " * 100000,
        "http://" + "a@" * 50000, "x" * 100000 + "=", "eyJ" + "a." * 100000, "token" * 40000, "eyJaaaa-" * 25000,
        "${" * 100000, "token=\"" * 30000, "a" * 200000 + "://", "-u " * 60000, "tokentoken " * 20000 + "=",
        "<" * 200000, "sk-" * 60000, "xoxb-" * 40000, "SG." + "a" * 200000, "password:" + " " * 200000,
    ]
    for text in hostile:
        start = time.perf_counter()
        scrub_text(text)
        looks_like_inline_secret("API_KEY", text)
        url_has_credential(text)
        scrub_args([text, "--token", text])
        assert time.perf_counter() - start < 5, text[:20]
