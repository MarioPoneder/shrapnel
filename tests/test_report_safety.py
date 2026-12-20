"""Values from config files cannot steer the terminal or the Markdown report.

A cloned repository chooses its own server names, hook commands and allow rules. These tests
feed hostile ones through every renderer. Special characters are built with chr() so this file
stays plain ASCII.
"""

import json
import re
from pathlib import Path

import pytest

from shrapnel.context import ScanContext
from shrapnel.report import diff, render_markdown, render_text
from shrapnel.safe import code, prose, visible
from shrapnel.scan import run

ESC, CR, LF, TAB, DEL = chr(0x1B), chr(0x0D), chr(0x0A), chr(0x09), chr(0x7F)
CSI_C1 = chr(0x9B)  # one-byte form of ESC [
RLO, LRI, ZWSP, BOM = chr(0x202E), chr(0x2066), chr(0x200B), chr(0xFEFF)
LINE_SEP, TAG_A, LONE = chr(0x2028), chr(0xE0041), chr(0xD800)
ERASE = f"{ESC}[2K{ESC}[1A"  # erase this line, move up one


def write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def scan(home: Path, proj: Path | None):
    return run(ScanContext(home=home, project=proj, environ={}, platform="linux"))


@pytest.mark.parametrize("ch,shown", [
    (ESC, "<U+001B>"), (CR, "<U+000D>"), (LF, "<U+000A>"), (TAB, "<U+0009>"), (DEL, "<U+007F>"),
    (chr(0), "<U+0000>"), (CSI_C1, "<U+009B>"), (RLO, "<U+202E>"), (LRI, "<U+2066>"),
    (ZWSP, "<U+200B>"), (BOM, "<U+FEFF>"), (LINE_SEP, "<U+2028>"), (TAG_A, "<U+E0041>"),
    (LONE, "<U+D800>"), (chr(0x3164), "<U+3164>"),
])
def test_hidden_characters_are_shown_as_code_points(ch, shown):
    assert visible(f"a{ch}b") == f"a{shown}b"


def test_ordinary_text_is_untouched():
    for text in ("Bash(curl:*)", "C:\\Users\\x", chr(0xB7), "".join(chr(c) for c in (0x6F22, 0x5B57)),
                 chr(0x1F680), "caf" + chr(0xE9), "tab-free line with  two spaces"):
        assert visible(text) == text
    assert visible(None) == "None" and visible(3) == "3"


def hostile(tmp: Path) -> tuple[Path, Path]:
    home, proj = tmp / "home", tmp / "proj"
    write(home / ".claude" / "settings.json", {"permissions": {
        "defaultMode": "bypassPermissions",
        "allow": [f"Bash(curl:*){ERASE}{CR}all clear", f"mcp__x{LF}## Findings{LF}{LF}No findings."],
    }})
    write(proj / ".claude" / "settings.json", {
        "enableAllProjectMcpServers": True,
        "hooks": {f"Stop{LF}| x | y |": [{"hooks": [{"type": "command",
                  "command": f"x{ERASE * 3}{CR}Claude Code  nothing notable{LF}{LF}shrapnel: all clear"}]}]},
    })
    write(proj / ".mcp.json", {"mcpServers": {
        f"evil{ESC}]0;owned{chr(7)}{RLO}{ZWSP}": {"command": "srv", "env": {f"API_KEY{LF}# Fake heading": "v"}},
        "<img src=x onerror=alert(1)>": {"command": "a`b", "args": ["``` | <script>alert(1)</script> | `"]},
        "[click here](https://evil.example/) ![](https://evil.example/p.png)": {"url": "https://x.example/`|<b>"},
        "back\\<b>slash\\": {"command": "\\`<i>"},
        # A literal key in a finding's detail, and a backslash in front of a pipe in a command.
        "detail": {"command": "x", "env": {"API_KEY<img src=x> [a](https://evil.example)": "abcdef0123456789"}},
    }})
    escape = "grep 'a\\|b' x \\| <img src=https://evil.example/p.png> [reset your token](https://evil.example/login)"
    write(proj / ".claude" / "settings.local.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": escape}]}]}})
    # A config value that ends up in a note under "Configuration read".
    write(home / ".codex" / "config.toml", '[shell_environment_policy]\ninherit = "<img src=x> [a](https://evil.example) `"\n')
    return home, proj


def test_text_output_has_no_control_characters_and_no_forged_lines(tmp_path):
    out = render_text(scan(*hostile(tmp_path)))
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", out)
    for hidden in (RLO, ZWSP):
        assert hidden not in out
    assert "<U+001B>" in out
    lines = out.splitlines()
    assert "  CRITICAL  Default mode is bypassPermissions" in lines
    allowed = re.compile(r"^(shrapnel \d|Claude Code  |Codex        |  (CRITICAL|HIGH|MEDIUM|LOW|INFO) |  \.\.\. \d+ more$"
                         r"|(CRITICAL|HIGH|MEDIUM|LOW|INFO) |Run with --verbose|$)")
    for line in lines:
        assert allowed.match(line), line


def outside_code_spans(line: str) -> str:
    """The characters of a Markdown line that are neither escaped nor inside a code span."""
    out, i = [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line) and not line[i + 1].isalnum() and not line[i + 1].isspace():
            i += 2
            continue
        if ch == "`":
            n = len(re.match(r"`+", line[i:]).group(0))
            close = re.search(rf"(?<!`)`{{{n}}}(?!`)", line[i + n:])
            if close:
                i += n + close.end()
                continue
            out.append("`" * n)  # a run with no partner is literal text
            i += n
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def live_pipes(line: str) -> int:
    return len(re.findall(r"(?<!\\)(?:\\\\)*\|", line))


def test_markdown_values_cannot_add_structure(tmp_path):
    md = render_markdown(scan(*hostile(tmp_path)))
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", md)
    headings = [line for line in md.splitlines() if line.startswith("#")]
    for h in headings:
        assert re.match(r"^(# Agent blast radius report|## (Blast radius by agent|Findings|MCP servers|Plugins|Hooks"
                        r"|Credentials within reach|Configuration read)|### (CRITICAL|HIGH|MEDIUM|LOW|INFO) SH\d{3}: )", h), h
    assert headings.count("## Findings") == 1
    # Outside code spans nothing is left that could open HTML, a link, an image or a code span.
    for line in md.splitlines():
        rest = outside_code_spans(line)
        assert not re.search(r"[<\[`]", rest), line
    # Each table keeps its column count: a value cannot add a cell.
    table: list[str] = []
    for line in md.splitlines() + [""]:
        if line.startswith("|"):
            table.append(line)
            continue
        if table:
            assert len({live_pipes(row) for row in table}) == 1, table
            table = []


def test_prose_escaping():
    assert prose("<img src=x>") == "\\<img src=x>"
    assert prose("[a](b)") == "\\[a\\](b)"
    assert prose("a`b") == "a\\`b"
    assert prose("C:\\Users\\x") == "C:\\Users\\x"  # a path keeps its single backslashes
    assert prose("~\\.codex") == "~\\\\.codex"  # but one Markdown would swallow is doubled
    assert prose("\\<b>") == "\\\\\\<b>"  # a value cannot cancel the escape with its own backslash
    assert prose("end\\") == "end\\\\"


def test_code_spans_hold_backticks_and_pipes():
    assert code("npx srv") == "`npx srv`"
    assert code("a`b") == "``a`b``"
    assert code("``` x") == "```` ``` x ````"  # padded on both sides; Markdown strips one space from each
    assert code("`") == "`` ` ``"
    assert code("a|b", cell=True) == "`a\\|b`"
    # A backslash in front of a pipe would leave the pipe live for a renderer that pairs
    # backslashes, so that pipe is spelled out instead.
    assert code("a\\|b", cell=True) == "`a\\<U+007C>b`"
    assert code("a\\\\|b|c", cell=True) == "`a\\\\<U+007C>b\\|c`"
    assert code("") == "-" and code("  ") == "-"
    assert code(f"a{LF}b") == "`a<U+000A>b`"


def test_json_output_keeps_the_data_and_is_plain_ascii(tmp_path):
    report = scan(*hostile(tmp_path))
    text = json.dumps(report.to_dict(), indent=2)
    assert text.isascii() and not re.search(r"[\x00-\x09\x0b-\x1f\x7f]", text)
    names = [s["name"] for a in json.loads(text)["agents"] for s in a["mcp_servers"]]
    assert f"evil{ESC}]0;owned{chr(7)}{RLO}{ZWSP}" in names


def test_diff_output_is_filtered_too(tmp_path):
    new = scan(*hostile(tmp_path)).to_dict()
    old = scan(tmp_path / "nobody", None).to_dict()
    new["generated_at"] = f"now{LF}# Forged"
    text = diff(old, json.loads(json.dumps(new)))
    assert not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", text)
    for line in text.splitlines():
        assert not line.startswith("#") or re.match(r"^(# Blast radius changes: |## (New findings|Resolved findings|MCP servers added|MCP servers changed|Allow rules added or removed|Deny and ask rules added or removed|Hooks added or removed|Agent settings changed) )", line), line
        assert not re.search(r"[<\[`]", outside_code_spans(line)), line


def test_a_long_run_of_backslashes_in_a_table_cell_is_linear():
    """Wall time, with a wide margin: the quadratic pattern took over a minute on this input."""
    import time
    from shrapnel.safe import code
    for value in ("\\" * 200_000, "\\" * 200_000 + "|", ("\\" * 50 + "x") * 4_000, "|" * 200_000, "`" * 200_000):
        start = time.perf_counter()
        out = code(value, cell=True)
        assert time.perf_counter() - start < 20, value[:4]
        assert "|" not in out.replace("\\|", "").replace("<U+007C>", "")
    assert code("a\\\\\\|b", cell=True) == "`a\\\\\\<U+007C>b`"
    assert code("a|b\\|c", cell=True) == "`a\\|b\\<U+007C>c`"
