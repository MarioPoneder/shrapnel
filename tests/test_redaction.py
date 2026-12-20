"""Secret values never reach a report, and SH002 finds literal credentials without crying wolf.

Three questions are tested apart, as redact.py keeps them apart: where a credential belongs
(hidden whole), what is a strict pointer (the only thing shown there), and what looks like a
real credential (the only thing that raises SH002).

Every secret below is made up. Each carries the marker "LEAK" or "zzSECRET".
"""

import json
import time
from pathlib import Path

import pytest

from shrapnel.context import ScanContext
from shrapnel.redact import (
    SECRET_VALUE,
    args_have_credential,
    bearer_in_header,
    looks_like_inline_secret,
    rule_has_credential,
    scrub_args,
    scrub_rule,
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
JWT_LONG_HEADER = "eyJ" + "hbGciOiJSUzI1NiIsIng1YyI6WyJNSUlD" * 20 + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.SIGsecretLEAKsecretSIG"
MARKS = (M, "LEAK", B64)


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None = None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


def leaked(text: str) -> list[str]:
    return [m for m in MARKS if m in text]


# ---------------------------------------------------------------- question 1: a credential's place is hidden whole

ARG_CASES = [
    # header and assignment shapes that were printed whole
    ["npx", "mcp-remote", "https://x.example/mcp", "--header", f"Authorization: Bearer {M}1234567890"],
    ["npx", "mcp-remote", "https://x.example/mcp", f"--header=X-Api-Key:{M}2234567890"],
    ["curl", "-H", f"Authorization: Basic {B64}"],
    ["bash", "-c", f"API_TOKEN={M}4234567890 exec server"],
    ["npx", "-y", "@modelcontextprotocol/server-postgres", f"postgresql://admin:{M}5@db.example:5432/prod"],
    ["srv", f"--password={M}6", "--token", f"{M}7"],
    ["srv", "--auth-mode=none", "--client-secret", f"{M}8abcdefgh"],
    ["srv", "--auth-mode", "none", "--token", f"{M}9"],
    [f"srv --api-key {M}A234567890 --port 8080"],
    ["srv", f"sk_live_{M}B234567890"],
    ["srv", "--config", f"key=ghp_{M}C234567890abcdefghij"],
    ["curl", "-u", f"admin:{M}D", "https://x.example/"],
    ["node", "srv.js", f"https://x.example/hook?access_token={M}E234567890"],
    ["node", "srv.js", f"https://{M}F234567890abcdef@github.com/acme/repo.git"],
    ["sh", "-c", f"curl -s -d '{{\"token\": \"{M}G234567890\"}}' https://x.example/"],
    # whatever the value looks like: a leading dash, a dollar sign, digits, delimiters, quotes
    ["srv", "--token", "-Zq8secretLEAKlead99x"],
    ["srv", "--password", "$uperS3cretLEAKPw"],
    ["srv", "--password", "48291LEAK"[:5] + "LEAK"],
    ["srv", "--password=Pa55w0rdAAAA,tailLEAK;moreLEAK"],
    ["srv", "--api-key=Abc123Def456Ghi)tailLEAKparen&tailLEAKamp"],
    ["srv", "DB_PASSWORD=Pa55w0rd|pipeLEAKtail99"],
    ["srv", "--token=", "afterEMPTYLEAKsecret1"],
    ["srv", "--password", "hunter2${X}LEAKtemplate"],
    ["srv", "PASSWORD=%percentLEAKpw%"],
    ["srv", "--password", "`tickLEAKpw`"],
    ["srv", "--password", "<angleLEAKpw>"],
    ["srv", "--passphrase", "phraseLEAK7788"],
    ["srv", "--pat", "patLEAKvalue8899"],
    ["srv", "--key", "keyLEAKvalue8899"],
    ["srv", "--api" + chr(0x2011) + "key", "uniLEAKvalue8899"],  # a non-breaking hyphen in the flag
    # headers with a scheme shrapnel does not know, and a cookie
    ["srv", "-H", "Authorization: ApiKey ApiKeyLEAKvalue123"],
    ["srv", "--header", "Authorization: SSWS 00OktaLEAKtokenvalue"],
    ["srv", "-H", "Cookie: theme=dark; sess=sessLEAKvalue9"],
    # whole tokens that `main` hid
    ["srv", "eyJhbGciOiJSU0EtT0FFUCJ9.JWEsecretLEAKabcdefghij.ivivivivivivivivi.ciphertextciphertext.tagtagtagtagtag"],
    ["srv", JWT_LONG_HEADER],
    ["srv", "sk-abcdefghijklmnopqrstuvwxLEAK"],
    # URL passwords with awkward characters, a short user token, a fragment with no "="
    ["srv", "postgres://admin:pa/ssLEAKslash@db.example/prod"],
    ["srv", 'postgres://admin:pa"ssLEAKquote@db.example/prod'],
    ["srv", "mysql://root:pw|ssLEAKpipe@db.example/prod"],
    ["srv", "mysql://root:pw<ssLEAKlt@db.example/prod"],
    ["srv", "mysql://root:pw ssLEAKspace@db.example/prod"],
    ["srv", "https://tok3nLEAK12@git.example/repo.git"],
    ["srv", "https://app.example/#fragLEAKabcdef123456"],
    ["srv", "https://h.example/mcp;token=semiLEAKtoken12345/sse"],
    # other tools' ways of taking a password
    ["srv", "Server=db;User Id=sa;Pwd=Sup3rLEAKPwd;"],
    ["sh", "-c", "printf 'machine h login u password netrcLEAKpw1' > ~/.netrc"],
    ["curl -u bob:userpwLEAK77 https://x.example"],
    ["wget", "--user=bob", "--password", "wgetLEAKpw77"],
    ["sshpass", "-p", "sshLEAKpw77", "ssh", "host"],
    ["srv", ["--token", "listLEAKvalue123"]],  # not text at all
]


@pytest.mark.parametrize("parts", ARG_CASES, ids=lambda p: str(p[-1])[:30])
def test_command_line_hides_the_secret(parts):
    shown = command_line(parts[0], parts[1:])
    assert not leaked(shown), shown
    assert not leaked(" ".join(scrub_args([p for p in parts if isinstance(p, str)])))


TEXT_CASES = [
    'curl -H "Authorization: ApiKey hookLEAKkey123" https://x.example',
    "curl -d '{\"password\":\"ab\\\"cdLEAKesc\"}' https://x.example",
    'mysql --password="my LEAKpass phrase" db',
    "mysql -u root -ppLEAKsecret99 db",
    "echo dockLEAKpw99aa | docker login -u bob --password-stdin",
    f"curl -H 'Authorization: Bearer {M}K234567890' https://hooks.example/T0/B0/{M}L234567890abcdef",
    f"./notify.sh --token {M}M234567890",
]


@pytest.mark.parametrize("text", TEXT_CASES)
def test_free_text_hides_the_secret(text):
    assert not leaked(scrub_text(text)), scrub_text(text)
    assert text_has_credential(text)


def test_the_value_is_hidden_to_the_end_of_its_argument():
    assert scrub_args(["srv", "--password=Pa55w0rd,tail;more|pipe&amp)paren"]) == ["srv", "--password=<redacted>"]
    assert scrub_args(["srv", "-H", "Cookie: a=1; sess=X"]) == ["srv", "-H", "Cookie: <redacted>"]
    assert scrub_args(["srv", "-H", "Authorization: Bearer abc def"]) == ["srv", "-H", "Authorization: Bearer <redacted>"]
    assert scrub_text('curl -H "Authorization: ApiKey X" https://x.example') == 'curl -H "Authorization: <redacted>" https://x.example'


def test_a_flag_with_an_inline_value_does_not_expose_the_next_one():
    # Before, "--password=x" marked the next argument as the secret, so "--token" was hidden
    # and the token after it was printed. The token is hidden now. The word "--token" stays
    # hidden as well: nothing the old code kept out of its output is put back.
    assert scrub_args(["srv", "--password=short", "--token", "tokenvalue1234"]) == \
        ["srv", "--password=<redacted>", "<redacted>", "<redacted>"]


# ---------------------------------------------------------------- question 2: only a strict pointer is shown


@pytest.mark.parametrize("pointer", ["${STRIPE_KEY}", "${env:STRIPE_KEY}", "{env:STRIPE_KEY}",
                                     "${input:stripe-key}", "$env:STRIPE_KEY", "op://vault/stripe/key"])
def test_a_strict_pointer_is_shown_and_not_reported(pointer):
    assert scrub_args(["srv", "--api-key", pointer]) == ["srv", "--api-key", pointer]
    assert scrub_args(["srv", f"API_KEY={pointer}"]) == ["srv", f"API_KEY={pointer}"]
    assert not args_have_credential("srv", ["--api-key", pointer, f"API_KEY={pointer}"])
    assert scrub_text(f"curl -H 'Authorization: Bearer {pointer}' https://x.example/") == \
        f"curl -H 'Authorization: Bearer {pointer}' https://x.example/"


@pytest.mark.parametrize("value", ["none", "true", "0", "48291", "<your-key>", "xxxxxxxx", "$mixedCase1", "%lower%", "${A}b", "$STRIPE_KEY", "%STRIPE_KEY%",
                                   "${VAR:-fallback}", "$(cat key)", "`cat key`", "-dash", "*x"])
def test_nothing_else_is_shown_in_a_credentials_place(value):
    assert scrub_args(["srv", "--api-key", value]) == ["srv", "--api-key", "<redacted>"]
    assert scrub_args(["srv", f"API_KEY={value}"]) == ["srv", "API_KEY=<redacted>"]


def test_flags_whose_next_word_is_not_the_credential():
    # --password-stdin reads it from standard input; --token-file names a file. In shell text
    # the word after such a flag is shown. In an argument list the old code hid it, so it
    # stays hidden there, and in neither place is it reported.
    for args in (["login", "--password-stdin", "ghcr.io"], ["--token-file", "/run/secrets/t"], ["--secret-name", "prod"],
                 ["--password-fd", "3"], ["--token-env", "GH_TOKEN"]):
        text = "srv " + " ".join(args)
        assert scrub_text(text) == text and not text_has_credential(text)
        assert scrub_args(["srv", *args]) == ["srv", *args[:-1], "<redacted>"]
        assert not args_have_credential("srv", args)


def test_what_is_not_in_a_credentials_place_stays_readable():
    assert command_line("docker", ["run", "--user", "1000:1000", "img"]) == "docker run --user 1000:1000 img"
    assert command_line("srv", ["https://auth.example.com:8443/mcp"]) == "srv https://auth.example.com:8443/mcp"
    for text in ("git push ssh://git@github.com/acme/repo.git", "node /opt/sk-toolkit-server-enhanced/index.js",
                 "PWD=/srv/app ./run.sh", "grep -r password: config/", "echo $CR_PAT | docker login -u bob --password-stdin ghcr.io"):
        assert scrub_text(text) == text
        assert not text_has_credential(text)


RULES_WITHOUT_A_SECRET = [
    "Bash(aws ecr get-login-password:*)", "Bash(export GH_TOKEN=*)", "Bash(pytest tests/test_auth.py::test_login)",
    "Bash(git log --author=alice)", "Bash(gh auth:*)", "Bash(docker login --password *)", "Bash(grep -r password: config/)",
    "Bash(docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com)",
    "Bash(az account get-access-token:*)", "mcp__srv__get_token", "WebFetch(domain:example.com)", "Read(./secrets/**)",
]


@pytest.mark.parametrize("rule", RULES_WITHOUT_A_SECRET)
def test_rules_without_a_secret_are_left_as_written(rule):
    assert scrub_rule(rule) == rule
    assert not rule_has_credential(rule)


def test_rules_with_a_secret_keep_their_shape():
    assert scrub_rule('Bash(curl -H "Authorization: Bearer ruleLEAKtoken123456" https://api.example/*)') == \
        'Bash(curl -H "Authorization: Bearer <redacted>" https://api.example/*)'
    assert scrub_rule("Bash(export API_TOKEN=denyLEAKtoken123456)") == "Bash(export API_TOKEN=<redacted>)"
    assert scrub_rule("Bash(curl --token askLEAKtoken1234567 *)") == "Bash(curl --token <redacted> *)"
    assert rule_has_credential("Bash(curl --token askLEAKtoken1234567 *)")


# ---------------------------------------------------------------- URLs

URL_CASES = [
    (f"https://x.example/mcp#access_token={M}1234567890", True),
    (f"https://mcp.example.com/api/mcp/s/{M}A234567890abcdefABCDEF/mcp", False),  # hidden, but not proof
    (f"https://user:p@{M}B@host.example/mcp", True),  # an @ inside the password
    (f"https://x.example/sse?api_key={M}C234567890", True),
    (f"https://x.example/sk_live_{M}D234567890/sse", True),
    (f"wss://x.example/ws?sig={M}E234", True),
    (f"https://h.example/mcp?authtoken={M}F234567", True),  # run-together names, as `main` matched them
    (f"https://h.example/mcp?accesstoken={M}G234567", True),
    (f"https://h.example/mcp?secretkey={M}H234567", True),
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


# ---------------------------------------------------------------- question 3: what raises SH002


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
    ("password", "config/"),  # grep -r password: config/
    ("--password", "ghcr.io"),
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
    ("VAULT_SECRET_ID", "4f8a2c1e-9b3d-4e7a-8c5f-1a2b3c4d5e6f"),  # an identifier in name only
    ("AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab"),  # base64 can start with a slash
    ("DB_PASSWORD", "$uperS3cretPw"),  # mixed case after the dollar: a password, not a variable
])
def test_values_that_are_literal_credentials(key, value):
    assert looks_like_inline_secret(key, value)


def test_bearer_header_references_and_placeholders():
    assert bearer_in_header("Bearer abcdef0123456789")
    assert not bearer_in_header("Bearer ${input:token}")
    assert not bearer_in_header("Bearer <token>")


def test_secret_value_still_matches_the_whole_token():
    # The public pattern keeps the meaning it had: substituting it hides the token to its end.
    for token in ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "sk-abcdefghijklmnopqrstuvwxyz", "sk_live_" + "0123456789abcdefghijklmn",
                  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"):
        assert SECRET_VALUE.sub("<redacted>", token) == "<redacted>", token


# ---------------------------------------------------------------- end to end


def leaky(tmp: Path) -> tuple[Path, Path]:
    home, proj = tmp / "home", tmp / "proj"
    servers = {f"s{i}": {"command": parts[0], "args": parts[1:]} for i, parts in enumerate(ARG_CASES)}
    servers.update({f"u{i}": {"url": url} for i, (url, _) in enumerate(URL_CASES)})
    servers["sk-ant-nameLEAK0123456789abcdef"] = {"command": "x", "env": {"sk-ant-envkLEAK0123456789abcdef": "1"}}
    write(home / ".claude.json", {"mcpServers": servers})
    write(home / ".claude" / "settings.json", {
        "permissions": {
            "allow": [f"Bash(curl -H \"Authorization: Bearer {M}H234567890\" https://api.example/*)",
                      f"Bash(GITHUB_TOKEN=ghp_{M}I234567890abcdefghij gh api:*)"],
            "deny": [f"Bash(psql postgresql://admin:{M}J@db.example/prod)"],
            "additionalDirectories": ["/data/sk-ant-dirLEAKtoken1234567890abc"],
        },
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": TEXT_CASES[5]}]}],
                  "sk-ant-eventLEAK0123456789abcdef": [{"hooks": [{"type": "command", "command": "true"}]}]},
        "enabledPlugins": {"mailer@acme": True},
    })
    write(proj / ".claude" / "settings.json", {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": TEXT_CASES[6]}]}]}})
    plugin = home / ".claude" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
    write(plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": f"sync.sh --token {M}Q234567890"}]}]}})
    codex_plugin = home / ".codex" / "plugins" / "cache" / "acme" / "mailer" / "1.0.0"
    write(codex_plugin / "hooks" / "hooks.json", {"hooks": {"Stop": [{"hooks": [{"command": f"sync.sh --api-key={M}R234567890"}]}]}})
    write(home / ".codex" / "config.toml",
          f'sandbox_mode = "sk-ant-sbmLEAK0123456789abcdef"\n[plugins."mailer@acme"]\nenabled = true\n'
          f'[mcp_servers.db]\ncommand = "pg-mcp"\nargs = ["--password", "{M}N"]\n'
          f'[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\ncommand = "notify --api-key={M}O234567890"\n')
    write(home / ".cursor" / "cli-config.json",
          {"permissions": {"allow": [f"Shell(curl -u admin:{M}P https://x.example)"], "deny": []}})
    write(home / ".gemini" / "settings.json", {"tools": {"sandbox": "docker run -e API_TOKEN=sbxLEAKtoken123456 img"}})
    return home, proj


def test_no_secret_in_any_output_format(tmp_path):
    home, proj = leaky(tmp_path)
    report = scan(home, proj)
    hooks = [h.command for a in report.agents for h in a.hooks]
    assert len(hooks) == 6 and sum("<redacted>" in h for h in hooks) == 5  # settings, plugins and Codex alike
    outputs = {
        "text": render_text(report, top=99),
        "md": render_markdown(report),
        "json": json.dumps(report.to_dict()),
        "diff": diff(scan(tmp_path / "nobody").to_dict(), report.to_dict()),
    }
    for name, text in outputs.items():
        assert not leaked(text), (name, leaked(text))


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


def test_commands_without_a_credential_raise_nothing(tmp_path):
    login = "echo $CR_PAT | docker login -u bob --password-stdin ghcr.io"
    write(tmp_path / ".claude" / "settings.json", {
        "permissions": {"allow": RULES_WITHOUT_A_SECRET},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": login}]}]},
    })
    write(tmp_path / ".claude.json", {"mcpServers": {"reg": {"command": "sh", "args": ["-c", login]}}})
    report = scan(tmp_path)
    assert not [f for f in report.findings if f.rule == "SH002"]
    cc = report.agents[0]
    assert cc.allow_rules == RULES_WITHOUT_A_SECRET and cc.hooks[0].command == login
    # The same command as a server's argument: nothing expands $CR_PAT there, so it is hidden,
    # and the registry host is not mistaken for a secret.
    assert cc.mcp_servers[0].target == "sh -c 'echo <redacted> | docker login -u bob --password-stdin ghcr.io'"


def test_settings_of_the_wrong_type_do_not_stop_the_scan(tmp_path):
    write(tmp_path / ".claude" / "settings.json", {"permissions": {"allow": 7, "deny": "x", "ask": {"a": 1}, "additionalDirectories": 3}})
    write(tmp_path / ".cursor" / "cli-config.json", {"permissions": {"allow": 7, "deny": {"a": 1}}})
    report = scan(tmp_path)
    assert report.agents[0].allow_rules == [] and len(report.agents) == 2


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
        '"' + '\\"' * 100000, "'" * 100001, "\"'" * 100000, '"a ' * 60000, "Authorization: " + "x " * 100000,
        "--token " * 50000, "a=b;" * 50000, '"' * 5 + "(" * 100000, "echo " + "x " * 50000 + "| docker login --password-stdin",
        "echo x | --password-stdin " * 20000, "a=b;" * 100000, "login password x " * 30000,
    ]
    for text in hostile:
        start = time.perf_counter()
        scrub_text(text)
        scrub_rule(text)
        looks_like_inline_secret("API_KEY", text)
        url_has_credential(text)
        scrub_args([text, "--token", text])
        assert time.perf_counter() - start < 5, text[:20]


# ---------------------------------------------------------------- a name with a colon is not always a key

S = "hunter2Zq9xK7mP4wLEAK"  # a made-up secret with no known prefix

NAMES_WITH_A_COLON = [
    "npm run auth:generate-keys", "npm run auth:check-session-tokens", "npm run auth:login", "bin/rails credentials:edit",
    "docker run auth-service:latest-2024-build", "docker run --rm ghcr.io/org/auth-service:v1.2.3-alpine3.19",
    "ssh auth.internal:2222", "php artisan passport:install", "kubectl port-forward svc/auth-token-svc 8080:80",
    "git commit -m 'password: do not log it anywhere'", 'git commit -m "fix auth: handle token refresh properly"',
]


@pytest.mark.parametrize("text", NAMES_WITH_A_COLON)
def test_a_readable_value_after_a_secret_sounding_name_is_shown_and_not_reported(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({text})"
    assert not rule_has_credential(f"Bash({text})")
    assert scrub_args(["sh", "-c", text]) == ["sh", "-c", text]
    assert not args_have_credential("sh", ["-c", text])


def test_a_plugin_skill_and_an_image_tag_raise_nothing(tmp_path):
    rules = ["Bash(npm run auth:generate-keys)", "Skill(token-manager:rotate-everything)",
             "Bash(docker run auth-service:latest-2024-build)", "Bash(git commit -m 'password: do not log it anywhere')"]
    write(tmp_path / ".claude" / "settings.json", {
        "permissions": {"allow": rules},
        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "npm run auth:check-session-tokens"}]}]},
    })
    write(tmp_path / ".claude.json", {"mcpServers": {"c": {"command": "docker", "args": ["run", "ghcr.io/org/auth-service:v1.2.3-alpine3.19"]}}})
    report = scan(tmp_path)
    assert not [f.title for f in report.findings if f.rule == "SH002"]
    cc = report.agents[0]
    assert cc.allow_rules == rules and cc.hooks[0].command == "npm run auth:check-session-tokens"
    assert cc.mcp_servers[0].target == "docker run ghcr.io/org/auth-service:v1.2.3-alpine3.19"


@pytest.mark.parametrize("text,shown", [
    (f"srv password:{S}", "srv password:<redacted>"),
    (f"srv token:{S}", "srv token:<redacted>"),
    (f"srv -token:{S}", "srv -token:<redacted>"),
    ("srv auth:0a1b2c3d4e5f60718293a4b5c6d7e8f9zzSECRET", "srv auth:<redacted>"),
    ("srv token:123e4567-e89b-12d3-a456-426614174000", "srv token:<redacted>"),
    ("srv api-key:xkqzvbnmwrtpLEAK", "srv api-key:<redacted>"),  # letters only, but no word
    (f'curl -d \'{{"token":"{S}"}}\' https://x.example', 'curl -d \'{"token":<redacted>\' https://x.example'),
    (f"curl -H 'Authorization: Bearer {S}' https://x.example", "curl -H 'Authorization: Bearer <redacted>' https://x.example"),
    (f"curl -H 'X-Api-Key: {S}' https://x.example", "curl -H 'X-Api-Key: <redacted>' https://x.example"),
])
def test_a_random_value_after_a_secret_sounding_name_stays_hidden_and_reported(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)


def test_a_password_after_a_colon_is_hidden_however_readable():
    # The name says password, so the value is one, readable or not.
    assert scrub_text("srv password:hunter2") == "srv password:<redacted>"
    assert scrub_text("srv db_passwd:correct-horse") == "srv db_passwd:<redacted>"
    assert scrub_text('srv --config {"token":"word"}') == 'srv --config {"token":<redacted>'  # quoted: a value, not a script name
    assert scrub_text("echo 'password: hunter2'") == "echo 'password: <redacted>'"  # one word is a value, not a sentence
    assert scrub_text("echo 'Authorization: do not log it anywhere'") == "echo 'Authorization: <redacted>'"


# ---------------------------------------------------------------- headers written in other ways


def test_a_header_with_no_space_after_the_colon_keeps_its_scheme_and_hides_the_value():
    args = ["npx", "srv", "--header", f"Authorization:Bearer {S}"]
    assert scrub_args(args) == ["npx", "srv", "--header", "Authorization:Bearer <redacted>"]
    assert args_have_credential(args[0], args[1:])
    assert scrub_text(f"curl -H 'Authorization:Bearer {S}' https://x.example") == "curl -H 'Authorization:Bearer <redacted>' https://x.example"
    assert scrub_text(f"curl -H Authorization:Bearer {S} https://x.example") == "curl -H Authorization:Bearer <redacted> https://x.example"


def test_a_header_spread_over_separate_arguments_hides_the_value():
    args = ["npx", "srv", "--header", "Authorization:", "Bearer", S]
    assert scrub_args(args) == ["npx", "srv", "--header", "Authorization:", "Bearer", "<redacted>"]
    assert args_have_credential(args[0], args[1:])
    assert scrub_args(["npx", "srv", "--header", "Authorization:", f"Bearer {S}"])[-1] == "Bearer <redacted>"
    # Without a scheme word nothing says a credential follows.
    assert scrub_text("grep -r password: src") == "grep -r password: src"
    assert scrub_args(["srv", "--note", "token:", "Bearer"]) == ["srv", "--note", "token:", "Bearer"]


# ---------------------------------------------------------------- flags


@pytest.mark.parametrize("flag", ["--key", "--pass", "--pat", "--pwd"])
def test_a_short_secret_flag_hides_its_value_after_an_equals_sign_too(flag):
    assert scrub_args(["npx", "srv", flag, S]) == ["npx", "srv", flag, "<redacted>"]
    assert scrub_args(["npx", "srv", f"{flag}={S}"]) == ["npx", "srv", f"{flag}=<redacted>"]
    assert scrub_text(f"srv {flag}={S} run") == f"srv {flag}=<redacted> run"
    assert "LEAK" not in command_line("npx", ["srv", f"{flag}={S} and more"])
    assert scrub_args(["npx", "srv", f"{flag}=${{SRV_KEY}}"]) == ["npx", "srv", f"{flag}=${{SRV_KEY}}"]


def test_a_flag_name_with_accents_is_read_without_them():
    assert scrub_args(["npx", "srv", "--tökén", S]) == ["npx", "srv", "--tökén", "<redacted>"]
    assert scrub_text(f"srv --tökén {S}") == "srv --tökén <redacted>"
    assert scrub_text(f"srv --pässwörd={S}") == "srv --pässwörd=<redacted>"
    assert scrub_text(f"srv tökén={S}") == "srv tökén=<redacted>"
    assert args_have_credential("npx", ["srv", "--tökén", S])


# ---------------------------------------------------------------- one program's rules follow the program

PROGRAM_CASES = [
    (f"cd /srv && curl -u admin:{S} https://x.example/api", "cd /srv && curl -u admin:<redacted> https://x.example/api"),
    (f"curl -uadmin:{S} https://x.example/api", "curl -uadmin:<redacted> https://x.example/api"),
    (f"curl -sSu admin:{S} https://x.example/api", "curl -sSu admin:<redacted> https://x.example/api"),
    (f"curl --user=admin:{S} https://x.example/api", "curl --user=admin:<redacted> https://x.example/api"),
    (f"true; /usr/bin/curl --user admin:{S} https://x.example", "true; /usr/bin/curl --user admin:<redacted> https://x.example"),
    (f"cat list | xargs curl -u admin:{S}", "cat list | xargs curl -u admin:<redacted>"),
    (f"sudo mysql -uroot -p{S} db", "sudo mysql -uroot -p<redacted> db"),
    (f"sudo -u dba mysql -p{S}", "sudo -u dba mysql -p<redacted>"),
    (f"docker exec db mysql -p{S}", "docker exec db mysql -p<redacted>"),
    (f"docker exec -it -e TZ=UTC db mysql -p{S}", "docker exec -it -e TZ=UTC db mysql -p<redacted>"),
    (f"docker compose exec db mysqldump -p{S} app", "docker compose exec db mysqldump -p<redacted> app"),
    (f"kubectl exec db-0 -- mysql -p{S}", "kubectl exec db-0 -- mysql -p<redacted>"),
    (f"LANG=C env TZ=UTC mysql -p{S}", "LANG=C env TZ=UTC mysql -p<redacted>"),
    (f"if mysql -p{S} -e 'select 1'; then echo up; fi", "if mysql -p<redacted> -e 'select 1'; then echo up; fi"),
    (f"cd /srv\nmysql -p{S} db", "cd /srv\nmysql -p<redacted> db"),
    (f"echo $(mysql -p{S} -e 'select 1')", "echo $(mysql -p<redacted> -e 'select 1')"),
    (f"sshpass -p{S} ssh host", "sshpass -p<redacted> ssh host"),
    (f"cd x; sshpass -p {S} ssh host", "cd x; sshpass -p <redacted> ssh host"),
    (f"timeout 30 sshpass -p {S} ssh host", "timeout 30 sshpass -p <redacted> ssh host"),
]


@pytest.mark.parametrize("text,shown", PROGRAM_CASES)
def test_program_rules_apply_to_every_command_in_a_line(text, shown):
    assert scrub_text(text) == shown
    assert text_has_credential(text)
    assert scrub_rule(f"Bash({text})") == f"Bash({shown})"
    assert scrub_args(["bash", "-c", text]) == ["bash", "-c", shown]
    assert args_have_credential("bash", ["-c", text])


def test_program_rules_apply_behind_a_wrapper_in_an_argument_list():
    assert scrub_args(["sudo", "mysql", "-uroot", f"-p{S}"]) == ["sudo", "mysql", "-uroot", "-p<redacted>"]
    assert scrub_args(["docker", "exec", "db", "mysql", f"-p{S}"]) == ["docker", "exec", "db", "mysql", "-p<redacted>"]
    assert args_have_credential("docker", ["exec", "db", "mysql", f"-p{S}"])


@pytest.mark.parametrize("text", [
    "find /var/lib/mysql -print", "ls /usr/local/mysql -print0", "echo mysql -pfoo", "grep curl -u notes.txt",
    "docker run mysql -p3306", "docker logs mysql -plain", "sudo -u mysql mysqld -p3306", "tar -xf sshpass -pv",
    "git log --author=curl -u", "curl -sS https://x.example/menu", "rsync -pu src dst",
])
def test_program_rules_stay_tied_to_the_command_position(text):
    assert scrub_text(text) == text
    assert not text_has_credential(text)


# ---------------------------------------------------------------- other places a secret was printed


def test_only_a_plausible_op_reference_is_shown():
    assert scrub_args(["srv", "--token", "op://vault/item/field"]) == ["srv", "--token", "op://vault/item/field"]
    assert scrub_args(["srv", "--token", "op://Private/stripe/api/secret-key"]) == ["srv", "--token", "op://Private/stripe/api/secret-key"]
    for value in (f"op://vault/item/{S}", f"op://{S}", "op://vault/item", f"op://vault/item/field {S}", "op://a/b/c/d/e"):
        assert scrub_args(["srv", "--token", value]) == ["srv", "--token", "<redacted>"], value
        assert scrub_args(["srv", f"API_KEY={value}"]) == ["srv", "API_KEY=<redacted>"], value
        assert not args_have_credential("srv", ["--token", value.split()[0]])  # hidden, and still no finding


def test_a_session_id_in_a_url_path_is_hidden_and_reported():
    assert scrub_url(f"https://x.example/a;jsessionid={S}") == "https://x.example/a;jsessionid=<redacted>"
    assert url_has_credential(f"https://x.example/a;jsessionid={S}")
    assert scrub_args(["srv", f"https://x.example/a;jsessionid={S}"]) == ["srv", "https://x.example/a;jsessionid=<redacted>"]
    assert scrub_url("https://x.example/a;v=2;lang=en") == "https://x.example/a;v=2;lang=en"
    assert not url_has_credential("https://x.example/a;v=2;lang=en")


def test_a_here_string_for_a_flag_that_reads_standard_input_is_hidden():
    assert scrub_text(f"docker login -u me --password-stdin ghcr.io <<< {S}") == "docker login -u me --password-stdin ghcr.io <<< <redacted>"
    assert scrub_text(f"docker login -u me --password-stdin ghcr.io <<<{S}") == "docker login -u me --password-stdin ghcr.io <<<<redacted>"
    assert text_has_credential(f"docker login -u me --password-stdin ghcr.io <<< {S}")
    assert scrub_text('docker login --password-stdin ghcr.io <<< "$CR_PAT"') == 'docker login --password-stdin ghcr.io <<< "$CR_PAT"'
    assert scrub_text(f"printf '%s' {S} | gh auth login --with-token") == "printf <redacted> <redacted> | gh auth login --with-token"
    assert scrub_text("wc -l <<< some-words-here") == "wc -l <<< some-words-here"  # no secret flag, no secret


# ---------------------------------------------------------------- what is shown is not garbled


def test_a_command_substitution_is_a_pointer_and_is_shown_whole():
    for text in ("TOKEN=$(cat t) ./run.sh", "TOKEN=`cat t` ./run.sh", 'TOKEN="$(cat ~/.token)" ./run.sh', "export GH_TOKEN=$(gh auth token); gh pr list",
                 "TOKEN=$(vault read -field=token secret/x) ./deploy.sh", "srv --token $(cat t) --port 80", "srv --token ${SRV_TOKEN} --port 80"):
        assert scrub_text(text) == text
        assert not text_has_credential(text)
        assert scrub_rule(f"Bash({text})") == f"Bash({text})"
    # The command inside it is scrubbed like any other.
    assert scrub_text(f"TOKEN=$(curl -u admin:{S} https://x.example) ./run.sh") == "TOKEN=$(curl -u admin:<redacted> https://x.example) ./run.sh"
    assert text_has_credential(f"TOKEN=$(curl -u admin:{S} https://x.example) ./run.sh")
    assert scrub_text("TOKEN=$(echo sk-ant-substLEAK0123456789abcdef) ./run.sh") == "TOKEN=$(echo <redacted>) ./run.sh"
    # One that does not close is not a pointer, and nothing expands one in an argument list.
    assert "LEAK" not in scrub_text(f"TOKEN=$({S} ./run.sh")
    assert scrub_args(["srv", "--token", "$(cat t)"]) == ["srv", "--token", "<redacted>"]
    assert scrub_args(["srv", "API_KEY=$(cat t)"]) == ["srv", "API_KEY=<redacted>"]


def test_a_redirect_is_not_a_value():
    assert scrub_text("gh auth login --with-token < tok") == "gh auth login --with-token < tok"
    assert scrub_text("srv --token | tee log") == "srv --token | tee log"
    assert scrub_text(f"srv --token <<< {S}") == "srv --token <<< <redacted>"
    assert scrub_args(["srv", "--token", "<"]) == ["srv", "--token", "<redacted>"]  # an argument list has no redirects


def test_a_rule_keeps_its_closing_pattern():
    assert scrub_rule(f"Bash(mysql -uroot -p{S}:*)") == "Bash(mysql -uroot -p<redacted>:*)"
    assert scrub_rule(f"Bash(curl -u admin:{S}:*)") == "Bash(curl -u admin:<redacted>:*)"
    assert scrub_rule(f"Bash(GH_TOKEN={S} gh api:*)") == "Bash(GH_TOKEN=<redacted> gh api:*)"
    assert scrub_rule(f"Bash(export API_KEY={S}:*)") == "Bash(export API_KEY=<redacted>:*)"
    assert rule_has_credential(f"Bash(mysql -uroot -p{S}:*)")


# ---------------------------------------------------------------- time


def test_time_grows_in_step_with_the_input():
    # Eight times the words may take eight times as long, not sixty-four. The bound is loose
    # so that a busy machine does not fail it, and still far from what a quadratic walk gives.
    def seconds(text: str) -> float:
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            scrub_text(text)
            best = min(best, time.perf_counter() - start)
        return best

    for unit in ("--password-stdin ", "TOKEN=$(a ", "auth:a:", "mysql -pa ; ", "x <<< "):
        small, large = seconds(unit * 3_000), seconds(unit * 24_000)
        assert large < small * 28 + 0.05, (unit, small, large)
