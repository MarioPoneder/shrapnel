"""Find literal credentials in config values, and keep them out of reports.

Two jobs with different thresholds:

- Redaction (`scrub_text`, `scrub_args`, `scrub_url`) hides anything that may be a secret.
  Hiding too much costs a little readability, so it errs that way.
- Detection (`looks_like_inline_secret`, `url_has_credential`, `args_have_credential`,
  `text_has_credential`) feeds rule SH002. A false alarm there costs trust, so it wants a
  known token shape, or a secret-sounding name with a value that could be a secret.

Nothing here prints or returns a secret value.
"""

from __future__ import annotations

import re

REDACTED = "<redacted>"

# Key names that usually hold a credential.
SECRET_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE)",
    re.IGNORECASE,
)

_ENV_SEGMENTS = {"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PAT", "APIKEY", "CREDENTIAL", "CREDENTIALS", "COOKIE"}
_KEY_PREFIX = {"API", "ACCESS", "PRIVATE", "SECRET", "SIGNING", "ENCRYPTION", "MASTER", "SERVICE", "LICENSE"}


def is_secret_env_name(name: str) -> bool:
    """Segment-based match, so MAX_THINKING_TOKENS or *_SESSION_ID do not count."""
    parts = [p for p in re.split(r"[_\-.]", name.upper()) if p]
    if any(p in _ENV_SEGMENTS for p in parts):
        return True
    return any(p == "KEY" and i > 0 and parts[i - 1] in _KEY_PREFIX for i, p in enumerate(parts)) or (
        len(parts) > 1 and parts[-1] == "KEY"
    )


# ---------------------------------------------------------------- token shapes

# Published prefixes of well-known credentials. Each is distinctive enough to act on alone.
# Every count is bounded: a search then costs the same for hostile text as for any other.
# The rest of the token is taken by _redact_shapes().
_SHAPES = [
    r"sk-ant-[A-Za-z0-9_-]{16}",  # Anthropic
    r"[sr]k_(?:live|test)_[A-Za-z0-9]{10}",  # Stripe secret and restricted keys
    r"whsec_[A-Za-z0-9]{20}",  # Stripe webhook signing secret
    r"gh[pousr]_[A-Za-z0-9]{20}",  # GitHub
    r"github_pat_[A-Za-z0-9_]{20}",
    r"glpat-[A-Za-z0-9_-]{20}",  # GitLab
    r"xox[abeoprs]-[A-Za-z0-9-]{10}",  # Slack
    r"xapp-[A-Za-z0-9-]{10}",
    r"A[KS]IA[0-9A-Z]{16}",  # AWS access key ID, long-lived and temporary
    r"AIza[0-9A-Za-z_-]{30}",  # Google API key
    r"ya29\.[A-Za-z0-9_-]{20}",  # Google OAuth access token
    r"npm_[A-Za-z0-9]{30}",
    r"pypi-[A-Za-z0-9_-]{30}",
    r"hf_[A-Za-z0-9]{30}",  # Hugging Face
    r"SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16}",  # SendGrid
    r"dop_v1_[a-f0-9]{40}",  # DigitalOcean
    r"lin_api_[A-Za-z0-9]{20}",  # Linear
    r"ntn_[A-Za-z0-9]{20}",  # Notion
    r"figd_[A-Za-z0-9_-]{20}",  # Figma
    r"sntrys_[A-Za-z0-9_=-]{20}",  # Sentry
    r"gsk_[A-Za-z0-9]{20}",  # Groq
    r"xai-[A-Za-z0-9]{20}",
    r"r8_[A-Za-z0-9]{20}",  # Replicate
    r"tvly-[A-Za-z0-9-]{20}",  # Tavily
    r"pplx-[A-Za-z0-9]{20}",  # Perplexity
    r"sbp_[a-f0-9]{20}",  # Supabase
    r"eyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10}",  # JWT: header, then a payload that is a JSON object
    r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----",
]
_GENERIC_SK = r"sk-[A-Za-z0-9_-]{16}"  # OpenAI and many others

# Value shapes that are clearly a credential even under an innocent key name.
SECRET_VALUE = re.compile("^(?:" + "|".join(_SHAPES + [_GENERIC_SK]) + ")")
# The same shapes anywhere in a longer string. In the middle of text, "sk-" followed by words
# is often a package or folder name, so there the generic shape must contain a digit.
_SECRET_INSIDE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_SHAPES + [r"sk-(?=[A-Za-z_-]{0,200}[0-9])[A-Za-z0-9_-]{16}"]) + ")"
)
_TOKEN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-.=+~%")
_PEM_END = "PRIVATE KEY-----"


def _redact_shapes(text: str) -> tuple[str, int]:
    """Replace every known token shape, to the end of the token, and count them."""
    out: list[str] = []
    pos = hits = 0
    for m in _SECRET_INSIDE.finditer(text):
        if m.start() < pos:
            continue  # inside a token that is already hidden
        end = m.end()
        if m.group(0).startswith("-----BEGIN"):
            close = text.find(_PEM_END, end)
            end = close + len(_PEM_END) if close >= 0 else len(text)
        else:
            while end < len(text) and text[end] in _TOKEN_CHARS:
                end += 1
        out += [text[pos:m.start()], REDACTED]
        pos = end
        hits += 1
    out.append(text[pos:])
    return "".join(out), hits


# ---------------------------------------------------------------- references and placeholders

# A value that points at another variable instead of holding the secret.
INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{env:[^}]+\}$")
_WHOLE_REFERENCE = re.compile(
    r"^(\$[A-Za-z_][A-Za-z0-9_]*|\$env:[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\$\(.*\)|`.*`|op://.+)$"
)
# ${VAR}, ${VAR:-default}, ${env:VAR}, ${input:id} (VS Code asks the user), {env:VAR}.
_EMBEDDED_REFERENCE = re.compile(r"\$\{[^}]{1,200}\}|\{env:[^}]{1,200}\}")
# Text left in a template for the reader to replace.
_PLACEHOLDER = re.compile(
    r"^(<.*>|\*+|x{4,}|\.{3,}|your[-_ ].*|.*[-_ ]here|change[-_]?me|replace[-_]?me|placeholder|todo"
    r"|none|null|true|false|redacted)$",
    re.IGNORECASE,
)


# Values that are plainly a setting, not a secret, and read better left alone.
_HARMLESS = re.compile(r"^(<[^<>]*>|none|null|true|false|yes|no|on|off|\d{1,5})$", re.IGNORECASE)


def is_reference(value: str) -> bool:
    """True when the value names a variable, a prompt or a secret store, not the secret itself."""
    v = value.strip()
    return bool(INDIRECT.match(v) or _WHOLE_REFERENCE.match(v) or _EMBEDDED_REFERENCE.search(v))


# A secret-sounding key whose last word says the value is about the secret, not the secret.
_POINTER_WORDS = {
    "FILE", "PATH", "DIR", "URL", "URI", "HOST", "ENDPOINT", "DOMAIN", "METHOD", "TYPE", "MODE", "PROVIDER",
    "SCHEME", "FLOW", "REALM", "ISSUER", "AUDIENCE", "SCOPE", "SCOPES", "ENABLED", "DISABLED", "REQUIRED",
    "TTL", "EXPIRY", "EXPIRES", "LIMIT", "COUNT", "LENGTH", "SIZE", "NAME", "ID", "USER", "USERNAME",
    "HEADER", "PREFIX", "PORT", "TIMEOUT", "VERSION", "REGION", "ENV", "VAR", "HELPER", "COMMAND",
}
_FILE_PATH = re.compile(r"^(~|\.{1,2})?[\\/][A-Za-z0-9._ \\/~-]*$|^[A-Za-z]:[\\/][A-Za-z0-9._ \\/~-]*$")
_PASSWORD_WORDS = {"PASSWORD", "PASSWD", "PASSPHRASE"}
# "AUTH" is part of these words without meaning a credential.
_AUTH_LOOKALIKES = {"AUTHOR", "AUTHORS", "AUTHORED", "AUTHORITY", "AUTHORITIES"}


def _words(key: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)  # apiKeyFile -> api_Key_File
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.upper()) if w]


def looks_like_inline_secret(key: str, value: object) -> bool:
    """True when a config entry holds a literal credential value."""
    if not isinstance(value, str) or not value.strip():
        return False
    v = value.strip()
    if SECRET_VALUE.match(v) or _SECRET_INSIDE.search(v):
        return True
    if is_reference(v) or _PLACEHOLDER.match(v):
        return False
    if any(_scrub_url(m.group(0), any_userinfo=False, keep_marker=True)[1] for m in _URL.finditer(v)):
        return True  # DATABASE_URL=postgresql://user:password@host/db
    words = _words(key)
    if not SECRET_NAME.search("_".join(w for w in words if w not in _AUTH_LOOKALIKES)):
        return False
    if (words and words[-1] in _POINTER_WORDS) or _FILE_PATH.match(v):
        return False  # GITHUB_TOKEN_FILE, AUTH_METHOD, GOOGLE_APPLICATION_CREDENTIALS=/path/key.json
    if any(p in w for w in words for p in _PASSWORD_WORDS):  # PGPASSWORD, dbPassword
        return True  # a password is a secret however short it is
    return len(v) >= 12 and " " not in v


def bearer_in_header(value: object) -> bool:
    if not isinstance(value, str):
        return False
    m = re.match(r"^\s*(Bearer|Basic|token)\s+(\S+)", value, re.IGNORECASE)
    return bool(m and not is_reference(m.group(2)) and not _PLACEHOLDER.match(m.group(2)))


# ---------------------------------------------------------------- URLs

_SECRET_PARAMS = {"TOKEN", "KEY", "APIKEY", "SECRET", "PASSWORD", "PASSWD", "PWD", "AUTH", "SIG", "SIGNATURE",
                  "JWT", "BEARER", "CREDENTIAL", "CREDENTIALS", "SESSION", "SID"}
_URL = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>`|]+")
_OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_.~=:%+-]{20,}$")


def _params_have_credential(params: str) -> bool:
    for pair in re.split(r"[&;]", params):
        name, eq, value = pair.partition("=")
        if eq and value and _SECRET_PARAMS & set(_words(name)) and not is_reference(value) and not _PLACEHOLDER.match(value):
            return True
    return False


def _opaque(segment: str) -> bool:
    """A long path segment of mixed letters and digits: a capability URL keeps its secret there."""
    return bool(
        _OPAQUE_SEGMENT.match(segment)
        and sum(c.isdigit() for c in segment) >= 3
        and sum(c.isalpha() for c in segment) >= 3
    )


def _split_url(url: str) -> tuple[str, str, str, str, str, str]:
    """(scheme://, userinfo, host, path, query, fragment). The password may itself hold an @."""
    scheme, sep, rest = url.partition("//")
    cut = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=len(rest))
    authority, tail = rest[:cut], rest[cut:]
    userinfo, _, host = authority.rpartition("@")
    tail, _, fragment = tail.partition("#")
    path, _, query = tail.partition("?")
    return scheme + sep, userinfo, host, path, query, fragment


def _scrub_url(url: str, any_userinfo: bool, keep_marker: bool) -> tuple[str, bool]:
    """Return the URL without its secrets, and whether it held a definite credential."""
    head, userinfo, host, path, query, fragment = _split_url(url)
    found = False
    web = head.lower().startswith(("http", "ws"))
    if userinfo:
        _, colon, password = userinfo.partition(":")
        literal = not is_reference(password if colon else userinfo)
        token_like = bool(colon and password) or len(userinfo) >= 16 or bool(_SECRET_INSIDE.search(userinfo))
        if any_userinfo or (literal and token_like):
            found = found or literal
            userinfo = REDACTED
    if _SECRET_INSIDE.search(path):
        found = True
    path = "/".join(REDACTED if (web and _opaque(seg)) or _SECRET_INSIDE.search(seg) else seg for seg in path.split("/"))
    found = found or _params_have_credential(query) or _params_have_credential(fragment)
    found = found or bool(_SECRET_INSIDE.search(query) or _SECRET_INSIDE.search(fragment))
    out = head + (userinfo + "@" if userinfo else "") + host + path
    if keep_marker:  # inside a command line, show that something was there
        out += ("?" + REDACTED if query else "") + ("#" + REDACTED if "=" in fragment else ("#" + fragment if fragment else ""))
    return out, found


def url_has_credential(url: str) -> bool:
    return _scrub_url(url, any_userinfo=True, keep_marker=False)[1]


def scrub_url(url: str) -> str:
    """Drop userinfo, query string and fragment, which often carry tokens, and token-like path segments."""
    return _scrub_url(url, any_userinfo=True, keep_marker=False)[0]


# ---------------------------------------------------------------- free text and argument lists

_KEYWORD = re.compile(
    r"TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|BEARER|COOKIE",
    re.IGNORECASE,
)
_WORD = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]+")
_VALUE = r"\"[^\"]*\"|'[^']*'|[^\s\"'&;|,)]+"
# What may follow a secret-sounding word: API_TOKEN=abc, password: abc, "token": "abc",
# Authorization: Bearer abc
_AFTER_KEY = re.compile(
    rf"([\"']?\s*[:=]\s*)((?:(?:Bearer|Basic|Token|Digest|Negotiate)\s+)?)({_VALUE})", re.IGNORECASE
)
# and after a flag: --token abc
_AFTER_FLAG = re.compile(rf"(\s+)()(?!-)({_VALUE})")
_FLAG = re.compile(r"^--?[A-Za-z0-9][A-Za-z0-9_.-]*$")
_CURL = re.compile(r"(?<![A-Za-z0-9_-])curl(\.exe)?(?![A-Za-z0-9_-])", re.IGNORECASE)
# curl -u name:password
_CURL_USER = re.compile(r"((?<![A-Za-z0-9_-])(?:-u|--user)[=\s]\s*[\"']?[^\s:\"']+:)([^\s\"']+)")


def _unquote(value: str) -> str:
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'" else value


def _redact_assignments(text: str) -> tuple[str, bool]:
    """Hide the value that follows each secret-sounding word. Every word is looked at once."""
    out: list[str] = []
    pos = 0
    found = False
    for word in _WORD.finditer(text):
        if word.start() < pos or not _KEYWORD.search(word.group(0)):
            continue
        key = word.group(0)
        rest = _AFTER_KEY.match(text, word.end()) or (key.startswith("-") and _AFTER_FLAG.match(text, word.end()))
        if not rest:
            continue
        sep, scheme, value = rest.groups()
        bare = _unquote(value)
        if is_reference(bare) or _HARMLESS.match(bare):
            continue
        found = found or (bool(scheme) and not _PLACEHOLDER.match(bare)) or looks_like_inline_secret(key, bare)
        out += [text[pos:word.end()], sep, scheme, REDACTED]
        pos = rest.end()
    out.append(text[pos:])
    return "".join(out), found


def _scrub_text(text: str) -> tuple[str, bool]:
    """Return the text without anything that may be a secret, and whether one was certain."""
    found = False

    def url(m: re.Match) -> str:
        nonlocal found
        out, hit = _scrub_url(m.group(0), any_userinfo=False, keep_marker=True)
        found = found or hit
        return out

    def curl_user(m: re.Match) -> str:
        nonlocal found
        if is_reference(m.group(2)):
            return m.group(0)
        found = True
        return m.group(1) + REDACTED

    text = _URL.sub(url, text)
    text, hit = _redact_assignments(text)
    found = found or hit
    if _CURL.search(text):
        text = _CURL_USER.sub(curl_user, text)
    text, shapes = _redact_shapes(text)
    return text, found or bool(shapes)


def scrub_text(text: str) -> str:
    """Hide secrets in free text such as a hook command or a whole command line."""
    return _scrub_text(text)[0]


def text_has_credential(text: str) -> bool:
    return _scrub_text(text)[1]


def _scrub_args(args: list[str]) -> tuple[list[str], bool]:
    out: list[str] = []
    found = False
    previous = ""
    curl = bool(args and _CURL.search(args[0]))
    for a in args:
        flag, previous = previous, a
        value_of_secret_flag = bool(_FLAG.match(flag) and SECRET_NAME.search(flag)) and not _FLAG.match(a)
        if value_of_secret_flag and not is_reference(a) and not _HARMLESS.match(a):
            out.append(REDACTED)
            found = found or looks_like_inline_secret(flag, a)
            previous = ""  # the value is used up: it is not a flag for the next argument
            continue
        if curl and flag in ("-u", "--user") and ":" in a and not is_reference(a):  # curl -u name:password
            out.append(a.split(":", 1)[0] + ":" + REDACTED)
            found = True
            continue
        scrubbed, hit = _scrub_text(a)
        out.append(scrubbed)
        found = found or hit
    return out, found


def scrub_args(args: list[str]) -> list[str]:
    """Hide argument values that look like secrets, so a report can be shared."""
    return _scrub_args(args)[0]


def args_have_credential(command: object, args: object) -> bool:
    """True when a server's command line holds a literal credential."""
    return _scrub_args(command_parts(command, args))[1]


def command_parts(command: object, args: object) -> list[str]:
    parts: list[str] = []
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts.extend(str(x) for x in command)
    if isinstance(args, list):
        parts.extend(str(x) for x in args)
    return parts
