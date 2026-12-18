"""Small helpers shared by the agent readers."""

from __future__ import annotations

import json
import re
import shlex
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path, PurePath, PureWindowsPath
from urllib.parse import quote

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


def read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def read_toml(path: Path) -> dict | None:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None


_PATH_CHAR = r"A-Za-z0-9_"
# Where a path can start: after something that is not part of a path, or straight after a
# one-letter flag such as -I or -v.
_PATH_START = rf"(?:(?<![{_PATH_CHAR}.~-])|(?<=(?<![{_PATH_CHAR}.~/\\-])-[A-Za-z]))"


def _home_pattern(home: PurePath) -> re.Pattern | None:
    """A regex that finds `home` inside free text, however the text spells it.

    On Windows the same folder can be written with either slash, doubled backslashes, any
    letter case, as a file:// URL (with the colon as %3A), or in the Git Bash and WSL forms
    (/c/Users/..., /mnt/c/Users/...). A path can also be glued to a one-letter flag, as in
    -I/home/name/include or -v/home/name:/data.

    Each head can only start a match at one place in a run of slashes, so the search stays
    linear on a long run.
    """
    parts = home.parts
    if len(parts) < 2:
        return None  # a bare root: replacing it would rewrite every path
    sep = r"[\\/]+"
    drive = home.drive
    if len(drive) == 2 and drive[1] == ":":
        letter = re.escape(drive[0])
        # C: with whatever is in front of it (-IC:\Users\...), /mnt/c and /cygdrive/c likewise
        # (vscode-remote://wsl+ubuntu/mnt/c/...), and a bare /c only at the start of a path.
        head = rf"(?:{letter}(?::|%3A)|(?:/mnt|/cygdrive)/{letter}(?=[\\/])|{_PATH_START}/{letter}(?=[\\/]))" + sep
    elif drive:  # UNC share
        head = r"(?<![\\/])[\\/]{2,}" + sep.join(re.escape(x) for x in re.split(r"[\\/]+", drive.strip("\\/"))) + sep
    else:
        head = rf"{_PATH_START}/"

    def part(name: str) -> str:
        encoded = quote(name)
        return re.escape(name) if encoded == name else f"(?:{re.escape(name)}|{re.escape(encoded)})"

    body = sep.join(part(x) for x in parts[1:])
    insensitive = isinstance(home, PureWindowsPath) or sys.platform == "darwin"
    return re.compile(head + body + rf"(?![{_PATH_CHAR}-])", re.IGNORECASE if insensitive else 0)


class PathDisplay:
    """Shows paths relative to home as ~ so reports don't leak usernames.

    Calling it formats one path. `text()` does the same for a home path that sits inside a
    longer string, such as a command line or a hook command.
    """

    def __init__(self, home: Path, project: Path | None = None, aliases: Iterable[Path] = ()):
        self.home = home
        self.project = project
        # Other spellings of the same folder, such as the path before symlinks were resolved.
        self.homes = [home] + [a for a in aliases if a != home]
        self._patterns = [pat for pat in (_home_pattern(h) for h in self.homes) if pat is not None]

    def __call__(self, p: Path | str) -> str:
        p = type(self.home)(p)
        # A project that is the home folder itself is shown as ~, never by its name.
        if self.project is not None and self.project not in self.homes:
            if p == self.project:
                return "."
            if p.is_relative_to(self.project):
                return "./" + p.relative_to(self.project).as_posix()
        for home in self.homes:
            if p == home:
                return "~"
            if p.is_relative_to(home):
                return "~/" + p.relative_to(home).as_posix()
        return self.text(str(p))

    def text(self, value: str) -> str:
        """Replace every spelling of the home folder inside `value` with ~."""
        for pat in self._patterns:
            value = pat.sub("~", value)
        return value
