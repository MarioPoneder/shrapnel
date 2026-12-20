"""Make text that came from a config file safe to print.

Server names, commands, hook commands, allow rules and paths are written by whoever wrote the
config file. For a cloned repository that is not the person reading the report. Everything
shrapnel prints goes through `visible()`, and Markdown output also through `prose()` or
`code()`. JSON output is left as data: `json.dumps` escapes it.
"""

from __future__ import annotations

import re
import unicodedata

# Characters that render as nothing, or as a blank, without being in a category below.
_BLANK = {
    0x034F,  # combining grapheme joiner
    0x115F, 0x1160, 0x3164, 0xFFA0,  # Hangul fillers
    0x2800,  # braille blank
}
# Cc: C0 and C1 controls, including ESC, CR, LF, TAB and DEL. Cf: bidi controls, zero-width
# characters, the BOM, soft hyphen, tag characters. Cs: lone surrogates. Zl, Zp: line and
# paragraph separators.
_HIDDEN_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}


def _hidden(ch: str) -> bool:
    if " " <= ch <= "~":
        return False
    code_point = ord(ch)
    if code_point in _BLANK or 0xE0100 <= code_point <= 0xE01EF:  # variation selector supplement
        return True
    return unicodedata.category(ch) in _HIDDEN_CATEGORIES


def visible(text: object) -> str:
    """One line of text with nothing hidden in it.

    Control characters would let a config value move the cursor, erase lines of the report or
    start new ones. Bidi controls reorder what the reader sees. Zero-width characters hide
    text or make two different names look the same. A lone surrogate cannot be encoded at all.
    Each one is shown as its code point, like <U+001B>, instead of being printed.
    """
    s = text if isinstance(text, str) else str(text)
    if s.isascii() and s.isprintable():
        return s
    return "".join(f"<U+{ord(ch):04X}>" if _hidden(ch) else ch for ch in s)


_PUNCT_AFTER_BACKSLASH = re.compile(r"\\(?=[!-/:-@\[-`{-~]|$)")
_MD_ACTIVE = re.compile(r"[`<\[\]]")


def prose(text: object) -> str:
    """Text for a Markdown heading, paragraph or table cell.

    The value stays readable as plain text but cannot start HTML, a link, an image or a code
    span. Emphasis markers are left alone: they can change how a word looks, not where a
    reader is sent.
    """
    s = visible(text)
    # A backslash that Markdown would read as an escape is doubled first, so a value cannot
    # use one to cancel the escapes added next. Other backslashes, as in C:\Users, stay.
    s = _PUNCT_AFTER_BACKSLASH.sub(r"\\\\", s)
    return _MD_ACTIVE.sub(lambda m: "\\" + m.group(0), s)


def code(text: object, cell: bool = False) -> str:
    """A Markdown code span that holds the value whatever backticks it contains."""
    s = visible(text)
    if not s.strip():
        return "-"
    longest = max((len(run) for run in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    if cell:
        # A pipe ends a table cell even inside a code span, unless a backslash is in front of
        # it. If the value already has a backslash there, renderers disagree on whether the
        # two cancel, so that pipe is spelled out instead of escaped.
        # Only the backslash next to the pipe is matched: a pattern that takes the whole run
        # of backslashes is retried from each of them, which is quadratic on a long run.
        s = re.sub(r"\\\|", r"\\<U+007C>", s).replace("|", "\\|")
    return f"{fence}{pad}{s}{pad}{fence}"
