"""Small helpers shared by the agent readers."""

from __future__ import annotations

import re
import shlex
import tomllib
from pathlib import Path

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


# Value shapes that are clearly a credential even under an innocent key name.
SECRET_VALUE = re.compile(
    r"^(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)

# A value that points at another variable instead of holding the secret.
INDIRECT = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{env:[^}]+\}$|^\{env:[^}]+\}$")


def looks_like_inline_secret(key: str, value: object) -> bool:
    """True when a config entry holds a literal credential value."""
    if not isinstance(value, str) or not value.strip():
        return False
    v = value.strip()
    if INDIRECT.match(v):
        return False
    if SECRET_VALUE.match(v):
        return True
    if SECRET_NAME.search(key) and len(v) >= 12 and " " not in v:
        return True
    return False


def bearer_in_header(value: object) -> bool:
    if not isinstance(value, str):
        return False
    m = re.match(r"^\s*(Bearer|Basic|token)\s+(\S+)", value, re.IGNORECASE)
    return bool(m and not INDIRECT.match(m.group(2)))


def scrub_args(args: list[str]) -> list[str]:
    """Hide argument values that look like secrets, so a report can be shared."""
    out: list[str] = []
    hide_next = False
    for a in args:
        if hide_next:
            out.append("<redacted>")
            hide_next = False
            continue
        if "=" in a:
            k, _, v = a.partition("=")
            if looks_like_inline_secret(k, v):
                out.append(f"{k}=<redacted>")
                continue
        if SECRET_VALUE.match(a):
            out.append("<redacted>")
            continue
        if a.startswith("-") and SECRET_NAME.search(a):
            hide_next = True
        out.append(a)
    return out


def url_has_credential(url: str) -> bool:
    host = url.split("//", 1)[-1].split("/", 1)[0]
    query = url.split("?", 1)[1].lower() if "?" in url else ""
    return "@" in host or any(k in query for k in ("token=", "key=", "secret=", "password=", "auth="))


def scrub_url(url: str) -> str:
    """Drop userinfo and query strings, which often carry tokens."""
    url = re.sub(r"//[^/@]+@", "//<redacted>@", url)
    return url.split("?", 1)[0]


def command_line(command: object, args: object) -> str:
    parts: list[str] = []
    if isinstance(command, str):
        parts.append(command)
    elif isinstance(command, list):
        parts.extend(str(x) for x in command)
    if isinstance(args, list):
        parts.extend(str(x) for x in args)
    return " ".join(shlex.quote(p) for p in scrub_args(parts))


# Reading config files lives in reading.py. The names stay importable from here.
from .reading import list_dir, read_json, read_toml  # noqa: E402,F401


class PathDisplay:
    """Shows paths relative to home as ~ so reports don't leak usernames."""

    def __init__(self, home: Path, project: Path | None = None):
        self.home = home
        self.project = project

    def __call__(self, p: Path | str) -> str:
        p = Path(p)
        if self.project is not None:
            if p == self.project:
                return "."
            if p.is_relative_to(self.project):
                return "./" + str(p.relative_to(self.project))
        if p.is_relative_to(self.home):
            return "~/" + str(p.relative_to(self.home))
        return str(p)
