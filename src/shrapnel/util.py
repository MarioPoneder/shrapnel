"""Small helpers shared by the agent readers."""

from __future__ import annotations

import re
import shlex
import sys
import tomllib
from collections.abc import Iterable
from pathlib import Path, PurePath, PureWindowsPath
from urllib.parse import quote

# Secret detection and redaction live in redact.py. The names stay importable from here.
from .redact import (  # noqa: E402,F401
    INDIRECT,
    SECRET_NAME,
    SECRET_VALUE,
    args_have_credential,
    bearer_in_header,
    command_parts,
    is_secret_env_name,
    looks_like_inline_secret,
    plain_target,
    rule_has_credential,
    scrub_args,
    scrub_rule,
    scrub_text,
    scrub_url,
    text_has_credential,
    url_has_credential,
)


def command_line(command: object, args: object) -> str:
    """A server's command and arguments as one line, with secrets hidden."""
    return " ".join(shlex.quote(p) for p in scrub_args(command_parts(command, args)))


def hook_command(command: object) -> tuple[str, bool]:
    """A hook's command with secrets hidden, and whether a credential is written into it.

    A command is shell text. One given as a list is an argument list and is read as one.
    """
    if isinstance(command, list):
        return command_line(command, None), args_have_credential(command, None)
    if isinstance(command, bool) or not isinstance(command, (str, int, float)):
        return "<not text>", False
    return scrub_text(str(command)), text_has_credential(str(command))


# Reading config files lives in reading.py. The names stay importable from here.
from .reading import list_dir, read_json, read_toml  # noqa: E402,F401


_PATH_CHAR = r"A-Za-z0-9_"
# Where a path can start: after something that is not part of a path, or straight after a
# one-letter flag such as -I or -v.
_PATH_START = rf"(?:(?<![{_PATH_CHAR}.~-])|(?<=(?<![{_PATH_CHAR}.~/\\-])-[A-Za-z]))"


# Where the home folder's name must not end: inside a longer name. With home /home/john these
# are other people's folders: /home/johnny, /home/john.doe, /home/john-old, /home/john%20smith
# and /home/john smith/x. A full stop that ends a sentence, and a space before a second
# argument that is not a path, do end the name.
_HOME_END = r"(?![\w+@~-])(?!\.\w)(?!%[0-9A-Fa-f]{2})(?! \w[^\s/\\'\"]*[\\/])"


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
    return re.compile(head + body + _HOME_END, re.IGNORECASE if insensitive else 0)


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
