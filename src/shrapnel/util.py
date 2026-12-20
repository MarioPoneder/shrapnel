"""Small helpers shared by the agent readers."""

from __future__ import annotations

import json
import shlex
import tomllib
from pathlib import Path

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
