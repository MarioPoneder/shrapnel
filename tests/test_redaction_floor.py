"""The floor: what the old scrubber kept out of its output, the new one keeps out too.

`scrub_args` and `scrub_url` existed before redact.py. A copy of those old versions is kept
below, word for word, with the patterns they used. Generated command lines and URLs with a
planted value are run through the old copy and through the current code. Wherever the old
output does not contain the planted value, the current output must not contain it either.

One exception is allowed: a value that is, as a whole, a pointer in a form that cannot be the
secret itself (${NAME}, ${env:NAME}, ${input:id}, {env:NAME}, $env:NAME, op://...).
"""

import json
import random
import re
import shlex
import string

import pytest

from shrapnel.context import ScanContext
from shrapnel.redact import args_have_credential, is_pointer, scrub_args, scrub_url, scrub_rule, scrub_text, url_has_credential
from shrapnel.scan import run
from shrapnel.util import command_line

# ---------------------------------------------------------------- the old code, as it was

OLD_SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE)",
    re.IGNORECASE,
)
OLD_SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
OLD_INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{env:[^}]+\}$")


def old_looks_like_inline_secret(key: str, value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    v = value.strip()
    if OLD_INDIRECT.match(v):
        return False
    if OLD_SECRET_VALUE.match(v):
        return True
    if OLD_SECRET_NAME.search(key) and len(v) >= 12 and " " not in v:
        return True
    return False


def old_scrub_args(args: list[str]) -> list[str]:
    out: list[str] = []
    hide_next = False
    for a in args:
        if hide_next:
            out.append("<redacted>")
            hide_next = False
            continue
        if "=" in a:
            k, _, v = a.partition("=")
            if old_looks_like_inline_secret(k, v):
                out.append(f"{k}=<redacted>")
                continue
        if OLD_SECRET_VALUE.match(a):
            out.append("<redacted>")
            continue
        if a.startswith("-") and OLD_SECRET_NAME.search(a):
            hide_next = True
        out.append(a)
    return out


def old_scrub_url(url: str) -> str:
    url = re.sub(r"//[^/@]+@", "//<redacted>@", url)
    return url.split("?", 1)[0]


def old_url_has_credential(url: str) -> bool:
    host = url.split("//", 1)[-1].split("/", 1)[0]
    query = url.split("?", 1)[1].lower() if "?" in url else ""
    return "@" in host or any(k in query for k in ("token=", "key=", "secret=", "password=", "auth="))


# ---------------------------------------------------------------- generated cases

LETTERS = string.ascii_letters + string.digits
SYMBOLS = "-_.~+/=:@%$!#*"
FLAGS = ["--token", "--api-key", "--apikey", "--password", "--secret", "--client-secret", "--access-key", "--private-key",
         "--auth-token", "--bearer", "--cookie", "--authorization", "--credential", "-p", "--key", "--auth", "--pass",
         "--name", "--url", "--config", "--max-tokens", "--token-file", "--password-stdin", "--no-token-cache",
         "--authorization-header", "--api-key-env", "--token-type", "--tokenizer", "-H", "--header", "-u", "--user",
         "-e", "--env", "-c", "--passphrase", "--pwd", "--session-token", "--x-api-key", "--auth-mode", "--author",
         "--secret-name", "--token-fd", "--password-file", "--cookie-jar", "--no-auth", "--use-auth"]
NAMES = ["API_KEY", "MY_GITHUB_TOKEN", "TOKEN", "DB_PASSWORD", "SECRET", "CLIENT_SECRET", "COOKIE_HEADER", "AUTHORIZATION",
         "NOTE", "REGION", "MAX_TOKENS", "API_KEY_ENV", "TOKEN_TYPE", "PRIVATE_KEY_FILE", "tokenizer", "apiKey", "password",
         "AUTHOR", "auth", "bearer", "cookie"]
UPPER = (20, 21, 22)  # the wraps below that upper-case the planted value
WRAPS = [lambda s: s, lambda s: "my-" + s, lambda s: "your_" + s, lambda s: "$" + s, lambda s: "%" + s + "%",
         lambda s: "<" + s + ">", lambda s: "env:" + s, lambda s: "${X:-" + s + "}", lambda s: "sk-" + s, lambda s: "ghp_" + s,
         lambda s: "-" + s, lambda s: s + ",tail", lambda s: "Bearer " + s, lambda s: "xxxx" + s, lambda s: s + "==",
         lambda s: "${" + s + "}", lambda s: "{{" + s + "}}", lambda s: "$env:" + s, lambda s: "op://" + s, lambda s: "{env:" + s + "}",
         lambda s: s.upper(), lambda s: "$" + s.upper(), lambda s: "%" + s.upper() + "%", lambda s: "/" + s, lambda s: "~" + s,
         lambda s: "https://" + s, lambda s: "true" + s, lambda s: "123" + s, lambda s: s + " " + s[:3], lambda s: "'" + s + "'",
         lambda s: "$(" + s + ")", lambda s: "`" + s + "`", lambda s: "*" + s, lambda s: s + "*", lambda s: "\"" + s + "\""]


POINTER_FORMS = {"${": "${X}", "$env:": "$env:X", "op://": "op://X", "{env:": "{env:X}"}


def cases(seed: int, count: int):
    """Yield (kind, input, planted value, the value as written)."""
    rng = random.Random(seed)
    for _ in range(count):
        core = "".join(rng.choice(LETTERS) for _ in range(rng.choice((5, 8, 12, 13, 20, 32, 33, 40)))) + "Q7"
        if rng.random() < 0.2:
            k = rng.randrange(1, len(core))
            core = core[:k] + rng.choice(SYMBOLS) + core[k:]
        wrap = rng.randrange(len(WRAPS))
        secret = WRAPS[wrap](core)
        planted = core.upper() if wrap in UPPER else core
        flag, name, flag2 = rng.choice(FLAGS), rng.choice(NAMES), rng.choice(FLAGS)
        if rng.random() < 0.15:
            yield "url", rng.choice([
                f"https://u:{secret}@h.example.com/x", f"https://{secret}@h.example.com/x",
                f"https://h.example.com/x?{name.lower()}={secret}", f"https://h.example.com/x?a=1&{name.lower()}={secret}",
                f"https://h.example.com/{secret}/x", f"wss://u:{secret}@h.example.com", f"//{secret}@h/x",
                f"https:///{secret}@h.example.com/x", f"https://h.example.com//{secret}@x/y", f"https://h.example.com/a//u:{secret}@b#f",
                # no scheme, and a scheme with one slash: the old code cut these at the "?" all the same
                f"h.example.com/x?{name.lower()}={secret}", f"h.example.com/x?a=1&{name.lower()}={secret}",
                f"https:/h.example.com/x?{name.lower()}={secret}", f"h.example.com:8443/x?{name.lower()}={secret}#f",
                f"h.example.com?{name.lower()}={secret}", f"/x/y?{name.lower()}={secret}", f"?{name.lower()}={secret}",
            ]), planted, secret
        else:
            yield "args", rng.choice([
                ["srv", flag, secret], ["srv", f"{flag}={secret}"], ["srv", f"{name}={secret}"],
                ["docker", "run", "-e", f"{name}={secret}", "img"], ["srv", "a", flag, secret, "b"], ["srv", flag2, flag, secret],
                ["srv", secret], ["srv", f"https://u:{secret}@h.example.com/x"], ["srv", f"https://h.example.com/x?{name.lower()}={secret}"],
                ["srv", f"https://h.example.com/{secret}/x"], ["srv", flag, f"{name}: {secret}"], ["srv", flag, f"{name}:{secret}"],
                ["srv", f"{flag}={name}: {secret}"], ["sh", "-c", f"{name}={secret} run"], ["sh", "-c", f"srv {flag} {secret}"],
                ["srv", "--config", json.dumps({name: secret})], [f"srv {flag} {secret}"], ["srv", flag, f"user:{secret}"],
                ["srv", f"prefix:{secret}"], ["srv", f"{name}={secret}", flag, "x"], ["srv", flag, flag, secret],
                ["srv", flag, secret, secret[:4]], [secret], [flag, secret], ["srv", flag2, flag, flag, secret],
                ["srv", f"{flag}=", secret], ["srv", flag, f"{name}={secret}"],
            ]), planted, secret


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_nothing_the_old_scrubber_hid_is_shown(seed):
    shown = []
    unreported = []
    pointers = set()
    for kind, given, planted, secret in cases(seed, 20_000):
        if kind == "url":
            old, new = old_scrub_url(given), scrub_url(given)
            # Without "//" the old test for a credential still holds: what it reported is reported.
            if "//" not in given and old_url_has_credential(given) and not url_has_credential(given):
                unreported.append(given)
        else:
            old, new = " ".join(old_scrub_args(list(given))), " ".join(scrub_args(list(given)))
            # The command line is built from scrub_args, then and now, so it is held to the same floor.
            old_line = " ".join(shlex.quote(part) for part in old_scrub_args(list(given)))
            if planted not in old_line and planted in command_line(given[0], given[1:]) and not is_pointer(secret):
                shown.append((given, command_line(given[0], given[1:])))
        if planted not in old and planted in new:
            if is_pointer(secret) and secret in new:
                pointers.add(next((form for start, form in POINTER_FORMS.items() if secret.startswith(start)), secret))
            else:
                shown.append((given, new))
    assert not shown, f"{len(shown)} cases show what the old code hid, for example {shown[:5]}"
    assert not unreported, f"{len(unreported)} URLs the old code reported are not reported, for example {unreported[:5]}"
    # The pointer forms that may be shown where the old code hid them. No $NAME, no %NAME%.
    assert pointers <= set(POINTER_FORMS.values()), pointers


def test_the_old_copy_behaves_as_main_did():
    # Spot checks that the copy above is the old behaviour, quirks included.
    assert old_scrub_args(["srv", "--token", "abc"]) == ["srv", "--token", "<redacted>"]
    assert old_scrub_args(["srv", "--password=short", "--token", "tokenvalue1234"]) == ["srv", "--password=short", "<redacted>", "tokenvalue1234"]
    assert old_scrub_args(["srv", "AUTHOR=zaphodbeeblebrox"]) == ["srv", "AUTHOR=<redacted>"]
    assert old_scrub_args(["srv", "--no-auth", "--token", "VALUE"]) == ["srv", "--no-auth", "<redacted>", "VALUE"]
    assert old_scrub_url("https:///login@host/x?q=1") == "https:///<redacted>@host/x"


FLOOR_EXAMPLES = [
    # the word after a flag that takes no credential: the old code hid it, so it stays hidden
    (["srv", "--password-stdin", "hunter2hunter2"], "hunter2hunter2"),
    (["srv", "--token-file", "hunter2hunter2"], "hunter2hunter2"),
    (["srv", "--cookie-jar", "hunter2hunter2"], "hunter2hunter2"),
    # AUTH inside AUTHOR
    (["srv", "--author", "zaphodbeeblebrox"], "zaphodbeeblebrox"),
    (["srv", "AUTHOR=zaphodbeeblebrox"], "zaphodbeeblebrox"),
    (["srv", "--config", '{"AUTHOR": "za=phodbeeblebrox1"}'], "phodbeeblebrox1"),
    # $NAME and %NAME%: nothing expands them in an argument list
    (["srv", "--token", "$SECRETPASSWORD1"], "SECRETPASSWORD1"),
    (["srv", "--token", "%SECRETPASSWORD1%"], "SECRETPASSWORD1"),
    (["srv", "API_KEY=%SECRETPASSWORD1%"], "SECRETPASSWORD1"),
]


@pytest.mark.parametrize("args,value", FLOOR_EXAMPLES)
def test_values_the_old_code_hid_stay_hidden(args, value):
    assert value not in " ".join(old_scrub_args(list(args)))
    assert value not in " ".join(scrub_args(list(args)))
    assert value not in command_line(args[0], args[1:])


def test_hidden_is_not_the_same_as_reported():
    # What the floor hides for the old code's reasons does not raise SH002 on its own.
    for args in (["--author", "zaphodbeeblebrox"], ["AUTHOR=zaphodbeeblebrox"], ["--password-stdin", "ghcr.io"],
                 ["--token-file", "/run/secrets/token"], ["--token", "$GITHUB_TOKEN"], ["API_KEY=%GITHUB_TOKEN%"]):
        assert "<redacted>" in " ".join(scrub_args(["srv", *args])), args
        assert not args_have_credential("srv", args), args


TWO_FLAGS = [
    ["srv", "--no-auth", "--token", "VALUEvalue123456"],  # printed by the old code as well
    ["srv", "--use-auth", "--api-key", "VALUEvalue123456"],
    ["srv", "--passphrase", "--client-secret", "VALUEvalue123456"],
    ["srv", "--token", "--token", "VALUEvalue123456"],
    ["srv", "--token", "--verbose", "--token", "VALUEvalue123456"],
    ["srv", "--token=", "--api-key", "VALUEvalue123456"],
]


@pytest.mark.parametrize("args", TWO_FLAGS)
def test_a_flag_in_a_values_place_does_not_expose_the_value_after_it(args):
    assert "VALUEvalue123456" not in " ".join(scrub_args(list(args)))
    assert "VALUEvalue123456" not in command_line(args[0], args[1:])
    assert args_have_credential(args[0], args[1:])  # and SH002 is raised for it
    assert "VALUEvalue123456" not in scrub_text(" ".join(args))


def test_two_flags_with_a_pointer_or_no_value_raise_nothing():
    assert scrub_args(["srv", "--no-auth", "--token", "${TOKEN}"]) == ["srv", "--no-auth", "<redacted>", "${TOKEN}"]
    assert not args_have_credential("srv", ["--no-auth", "--token", "${TOKEN}"])
    assert not args_have_credential("srv", ["--no-auth", "--verbose"])
    assert not args_have_credential("srv", ["--passphrase", "--client-secret"])


@pytest.mark.parametrize("url,login", [
    ("https:///login1234@host.example/x", "login1234"),  # three slashes
    ("//login1234@h/x", "login1234"),  # no scheme
    ("https://h.example.com//login1234@x/y", "login1234"),  # after a double slash in the path
    ("https://h.example.com/a//u:login1234@b#frag", "login1234"),
    ("https://u:login1234@h.example.com/x?next=//other5678@y", "login1234"),
])
def test_a_login_is_hidden_wherever_it_stands_in_a_url(url, login):
    assert login not in old_scrub_url(url)
    assert login not in scrub_url(url)
    assert "?" not in scrub_url(url) and "other5678" not in scrub_url(url)


URLS_WITHOUT_TWO_SLASHES = [
    ("mcp.example.com/sse?token=hunter2Zq9xK7mP4wB2", "mcp.example.com/sse"),
    ("https:/h.example/mcp?token=hunter2Zq9xK7mP4wB2", "https:/h.example/mcp"),
    ("h.example/mcp?x=1&api_key=hunter2Zq9xK7mP4wB2#frag", "h.example/mcp"),
    ("h.example:8443/mcp#access_token=hunter2Zq9xK7mP4wB2", "h.example:8443/mcp"),
]


@pytest.mark.parametrize("url,shown", URLS_WITHOUT_TWO_SLASHES)
def test_a_url_without_two_slashes_loses_its_query_and_is_reported(url, shown):
    assert scrub_url(url) == shown
    assert url_has_credential(url)


def test_a_server_url_without_two_slashes_is_scrubbed_and_reported(tmp_path):
    def write(path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    secret = "hunter2Zq9xK7mP4wB2"
    write(tmp_path / ".claude.json", json.dumps({"mcpServers": {"a": {"type": "sse", "url": f"mcp.example.com/sse?token={secret}"}}}))
    write(tmp_path / ".gemini" / "settings.json", json.dumps({"mcpServers": {"g": {"httpUrl": f"mcp.example.com/mcp?token={secret}"}}}))
    write(tmp_path / ".codex" / "config.toml", f'[mcp_servers.c]\nurl = "https:/h.example/mcp?token={secret}"\n')
    report = run(ScanContext(home=tmp_path, project=None, environ={}, platform="linux"))
    servers = {s.name: s for a in report.agents for s in a.mcp_servers}
    assert {n: s.target for n, s in servers.items()} == {"a": "mcp.example.com/sse", "g": "mcp.example.com/mcp", "c": "https:/h.example/mcp"}
    assert all(s.inline_secret_keys == ["url"] for s in servers.values())
    assert len([f for f in report.findings if f.rule == "SH002"]) == 3
    assert secret not in json.dumps(report.to_dict())


def test_what_shell_text_shows_that_argument_lists_do_not():
    # Hook commands and permission rules are shell text: a shell expands $NAME, and the old
    # code never scrubbed them, so there is no floor to hold. The same words in an argument
    # list are hidden.
    assert scrub_text("curl -H 'Authorization: Bearer $TOKEN' https://x.example/") == "curl -H 'Authorization: Bearer $TOKEN' https://x.example/"
    assert scrub_text("srv --token %TOKEN%") == "srv --token %TOKEN%"
    assert scrub_text("docker login --password-stdin ghcr.io") == "docker login --password-stdin ghcr.io"
    assert scrub_rule("Bash(export GH_TOKEN=*)") == "Bash(export GH_TOKEN=*)"
    assert scrub_args(["srv", "--token", "$TOKEN"]) == ["srv", "--token", "<redacted>"]
    assert scrub_args(["srv", "--token", "*"]) == ["srv", "--token", "<redacted>"]
    assert scrub_args(["docker", "login", "--password-stdin", "ghcr.io"]) == ["docker", "login", "--password-stdin", "<redacted>"]
    # In shell text a lower-case or mixed-case name is still hidden: it is what a password looks like.
    assert scrub_text("srv --token $uperS3cret") == "srv --token <redacted>"
