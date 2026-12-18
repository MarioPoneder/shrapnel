"""Read config files without trusting them, and remember the ones that could not be read.

A config file that exists but cannot be parsed must never read as "nothing to see". The agent
may parse it more leniently than shrapnel does, or the file may have been made unreadable on
purpose. Every such file is recorded with a reason, and the scan reports it.

The reason never quotes the file: only what kind of problem it was, and where.
"""

from __future__ import annotations

import json
import re
import stat
import tomllib
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

# Real config files are a few kilobytes; ~/.claude.json can reach a few megabytes. Past this
# size a file is not read at all, so a planted one cannot exhaust memory.
MAX_BYTES = 32 * 1024 * 1024
# Comments and trailing commas are removed by a plain loop, so only files a person could
# have written are tried.
MAX_LENIENT_CHARS = 4 * 1024 * 1024

# (path, reason) for each file that exists but could not be used, while a scan is running.
_problems: ContextVar[list[tuple[Path, str]] | None] = ContextVar("shrapnel_unreadable", default=None)


@contextmanager
def collect_unreadable(into: list[tuple[Path, str]]):
    """Record unreadable files in `into` for as long as the block runs."""
    token = _problems.set(into)
    try:
        yield into
    finally:
        _problems.reset(token)


def _unreadable(path: Path, reason: str) -> None:
    problems = _problems.get()
    if problems is not None and all(p != path for p, _ in problems):
        problems.append((path, reason))


def _os_reason(e: OSError) -> str:
    if isinstance(e, PermissionError):
        return "permission denied"
    return f"could not be opened ({e.strerror or type(e).__name__})"


def _read_text(path: Path) -> str | None:
    """The file's text, or None when it is missing or unusable. Unusable files are recorded."""
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None  # not there, which is the normal case
    except (OSError, ValueError) as e:  # a symlink loop, a name the OS rejects
        _unreadable(path, _os_reason(e) if isinstance(e, OSError) else "not a usable path")
        return None
    if not stat.S_ISREG(info.st_mode):
        # A folder, a FIFO or a device such as /dev/zero behind a symlink: never opened.
        _unreadable(path, "not a regular file")
        return None
    if info.st_size > MAX_BYTES:
        _unreadable(path, f"larger than {MAX_BYTES // (1024 * 1024)} MiB")
        return None
    try:
        with path.open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError as e:
        _unreadable(path, _os_reason(e))
        return None
    if len(raw) > MAX_BYTES:
        _unreadable(path, f"larger than {MAX_BYTES // (1024 * 1024)} MiB")
        return None
    try:
        return raw.decode("utf-8-sig")  # a byte order mark, common on Windows, is not an error
    except UnicodeDecodeError:
        _unreadable(path, "not valid UTF-8")
        return None


def strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings alone.

    VS Code reads its JSON files this way, and Gemini CLI strips comments from settings.json.
    One pass over the text for comments and one for commas, so the cost is linear.
    """
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(ch)
            i += 1
    text = "".join(out)

    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1  # a comma with nothing after it
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_json(path: Path, lenient: bool = False) -> dict | None:
    """Parse a JSON object. None when the file is missing or unusable; unusable is recorded.

    `lenient` is for agents that accept comments and trailing commas. Claude Code does not:
    its settings files are strict JSON.
    """
    text = _read_text(path)
    if text is None:
        return None
    if not text.strip():
        return {}  # an empty file sets nothing; Claude Code reads an empty settings file as {}
    try:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            if not lenient or len(text) > MAX_LENIENT_CHARS:
                raise
            try:
                data = json.loads(strip_json_comments(text))
            except json.JSONDecodeError:
                raise e from None  # report the position in the file as written
    except json.JSONDecodeError as e:
        _unreadable(path, f"not valid JSON (line {e.lineno}, column {e.colno})")
        return None
    except RecursionError:
        _unreadable(path, "not valid JSON (nested too deeply)")
        return None
    except ValueError:  # for example a number with more digits than Python will convert
        _unreadable(path, "not valid JSON")
        return None
    if not isinstance(data, dict):
        _unreadable(path, "not a JSON object")
        return None
    return data


_TOML_POSITION = re.compile(r"\(at (line \d+, column \d+|end of document)\)$")


def read_toml(path: Path) -> dict | None:
    """Parse a TOML file. None when the file is missing or unusable; unusable is recorded."""
    text = _read_text(path)
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        # The message can name keys from the file, so only its position is kept. Newer Pythons
        # give the position as attributes; older ones only at the end of the message.
        line, column = getattr(e, "lineno", None), getattr(e, "colno", None)
        where = _TOML_POSITION.search(str(e))
        if isinstance(line, int) and isinstance(column, int):
            _unreadable(path, f"not valid TOML (line {line}, column {column})")
        else:
            _unreadable(path, f"not valid TOML ({where.group(1)})" if where else "not valid TOML")
        return None
    except RecursionError:
        _unreadable(path, "not valid TOML (nested too deeply)")
        return None
    except ValueError:  # for example a number with more digits than Python will convert
        _unreadable(path, "not valid TOML")
        return None


def is_dir(path: Path) -> bool:
    """path.is_dir(), except that a folder shrapnel may not look into is recorded, not raised."""
    try:
        return path.is_dir()
    except (OSError, ValueError) as e:
        _unreadable(path, _os_reason(e) if isinstance(e, OSError) else "not a usable path")
        return False


def list_dir(path: Path) -> list[Path]:
    """Sorted entries of a folder. Empty when it is missing; a folder that cannot be listed is recorded."""
    try:
        return sorted(path.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return []
    except (OSError, ValueError) as e:
        _unreadable(path, _os_reason(e) if isinstance(e, OSError) else "not a usable path")
        return []
