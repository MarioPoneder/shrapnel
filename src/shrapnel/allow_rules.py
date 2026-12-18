"""Which allow rules approve arbitrary code or network use (rule SH003).

The reading of a rule follows how Claude Code matches it, from
https://code.claude.com/docs/en/permissions as of December 2026:

- `Bash` and `Bash(*)` match every command. So do `PowerShell` and `PowerShell(*)`.
- A `*` matches any text and can sit anywhere. `Bash(* --version)` matches any program.
- A trailing `:*` is another way to write a trailing ` *`.
- Before matching, Claude Code strips leading `VAR=value` assignments and the wrappers
  timeout, time, nice, nohup, stdbuf, command, builtin and noglob. A rule written with
  one of them in front is read the same way here.
- It does not strip runners such as npx, docker exec, devbox run, mise exec or direnv exec.
  A rule that ends in `*` after one of them approves whatever follows.
- PowerShell rules match without regard to case.

A rule is risky when the program it names can run other programs, evaluate code or talk to
the network, and for a few broad tools (git, npm, make and the like) when the `*` comes
straight after the program or after a subcommand that runs things.

This is a list, so it has gaps: any program can be given a way to run another. The list
aims at the ones people write rules for. Gemini CLI's `tools.allowed` entries are read the
same way: `run_shell_command(git)` is a prefix match, like `Bash(git *)`.
"""

from __future__ import annotations

import re

# The rule shapes shrapnel has always flagged. Kept as they were, so nothing found before is
# lost; everything below adds to them.
_LEGACY = re.compile(
    r"^Bash(\((\*|:\*|\s*)\))?$"
    r"|^Bash\((sudo|sh|bash|zsh|fish|python[0-9.]*|node|deno|bun|ruby|perl|php|npx|uvx|pipx|curl|wget|nc|ncat|ssh|scp|rsync|docker|kubectl|eval|env|xargs|aws|gcloud|az)\b",
    re.IGNORECASE,
)

_RULE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\((.*)\))?\s*$", re.DOTALL)

# Programs whose arguments are a command, code or a destination.
_SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "ash", "busybox", "nu", "elvish", "xonsh",
           "pwsh", "powershell", "cmd", "wsl"}
_INTERPRETERS = {"python", "python2", "python3", "py", "pypy", "pypy3", "node", "nodejs", "deno", "bun", "tsx",
                 "ts-node", "ruby", "perl", "php", "lua", "luajit", "rscript", "julia", "java", "groovy",
                 "osascript", "awk", "gawk", "mawk"}
_RUNNERS = {"sudo", "doas", "su", "env", "xargs", "eval", "exec", "source", ".", "npx", "bunx", "pnpx", "uvx", "pipx",
            "parallel", "script", "tmux", "screen", "chroot", "unshare", "strace", "ltrace", "gdb", "lldb",
            "start", "mshta", "rundll32", "regsvr32", "cscript", "wscript", "msiexec"}
_NETWORK = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp", "ssh", "scp", "rsync",
            "http", "https", "xh", "aria2c", "certutil", "bitsadmin"}
_CLOUD = {"docker", "podman", "kubectl", "aws", "gcloud", "az"}
_RUNS_ANYTHING = _SHELLS | _INTERPRETERS | _RUNNERS | _NETWORK | _CLOUD

# PowerShell commands that do the same, with their common aliases.
_POWERSHELL = {"invoke-expression", "iex", "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
               "start-process", "saps", "invoke-command", "icm", "start-job", "sajb", "invoke-item", "ii",
               "new-object", "add-type", "import-module", "ipmo", "&"}

# Tools that are safe for most subcommands but have some that run things. A rule is risky
# when the `*` follows the program directly, or follows one of these subcommands.
_BROAD: dict[str, set[str]] = {
    "git": {"-c"},  # git -c core.fsmonitor=<program> runs it
    "gh": {"api", "extension"},
    "npm": {"exec", "x", "install", "i", "ci"},
    "pnpm": {"dlx", "exec", "install", "i", "add"},
    "yarn": {"dlx", "exec", "add"},
    "pip": {"install"},
    "pip3": {"install"},
    "uv": {"run", "tool", "pip"},
    "poetry": {"run"},
    "pipenv": {"run"},
    "hatch": {"run"},
    "pdm": {"run"},
    "conda": {"run"},
    "mamba": {"run"},
    "bundle": {"exec"},
    "go": {"run", "install"},
    "cargo": {"install"},
    "make": set(),
    "just": set(),
    "nix": {"run", "shell", "develop"},
    "nix-shell": set(),
    "devbox": {"run"},
    "mise": {"exec", "x", "run"},
    "direnv": {"exec"},
    "brew": {"install"},
}

# What Claude Code strips from the front of a command before it matches a rule.
_WRAPPERS = {"timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob"}
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPER_ARGUMENT = re.compile(r"^(-.*|\d+(\.\d+)?[smhd]?)$")
_WORDS = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")


def _program(word: str) -> str:
    """The program a word names: no folders, no quotes, no .exe, lower case."""
    name = re.split(r"[\\/]", word.strip("\"'"))[-1].strip().lower()
    name = re.sub(r"\.(exe|cmd|bat|com|ps1)$", "", name)
    return re.sub(r"^(python|pypy)[0-9.]+$", r"\1", name)  # python3.12 -> python


def _shell_rule(spec: str | None, powershell: bool) -> str | None:
    if spec is None:
        return "every command"
    spec = spec.strip()
    if spec.endswith(":*"):
        spec = spec[:-2] + " *"
    if spec in ("", "*"):
        return "every command"
    # The program is at the front, so the front of a very long rule is enough. A quoted
    # first word may hold spaces: "C:\Program Files\nodejs\node.exe" *
    words = _WORDS.findall(spec[:2000])
    while words and _ASSIGNMENT.match(words[0]):
        words = words[1:]
    while words and _program(words[0]) in _WRAPPERS:
        if words[1:2] in (["-v"], ["-V"]):
            return None  # `command -v name` looks a command up; it does not run one
        words = words[1:]
        while words and _WRAPPER_ARGUMENT.match(words[0]):
            words = words[1:]
    if not words:
        return None
    if words[0].startswith("*"):
        return "any program"  # the wildcard stands in for the program
    if "*" in words[0]:
        # Bash(ls*) matches `ls -la` and `lsof`: every program whose name starts that way, and
        # every argument. Risky when one of those programs is: Bash(c*) takes in curl.
        start = _program(words[0].split("*", 1)[0])
        listed = _RUNS_ANYTHING | (_POWERSHELL if powershell else set())
        match = next((p for p in sorted(listed) if start and p.startswith(start)), None)
        if match:
            return f"matches '{match}', which runs commands or code, or reaches the network"
        return f"every '{start}' subcommand" if start in _BROAD and words[0].endswith("*") else None
    name = _program(words[0])
    if name in _RUNS_ANYTHING or (powershell and name in _POWERSHELL):
        return f"'{name}' runs commands or code, or reaches the network"
    if name in _BROAD:
        rest = words[1:]
        if rest and rest[0].startswith("*"):
            return f"every '{name}' subcommand"
        after = [w for w in rest[1:] if w != "--"]
        if name == "direnv":
            after = after[1:]  # direnv exec DIR command
        if rest and rest[0].lower() in _BROAD[name] and after and after[0].startswith("*"):
            return f"'{name} {rest[0]}' runs what follows"
    return None


def risky_allow_rule(rule: str) -> str | None:
    """Why an allow rule approves arbitrary code or network use, or None when it does not."""
    if _LEGACY.match(rule.strip()):
        return "runs commands or code, or reaches the network"
    m = _RULE.match(rule)
    if not m:
        return None
    tool, spec = m.group(1).lower(), m.group(2)
    if tool in ("bash", "powershell"):
        return _shell_rule(spec, powershell=tool == "powershell")
    if tool == "webfetch" and (spec is None or spec.strip() in ("", "*", "domain:*")):
        return "fetches any URL"
    return None


def risky_gemini_tool(entry: str) -> str | None:
    """The same for a Gemini CLI `tools.allowed` entry such as run_shell_command(git)."""
    m = _RULE.match(entry)
    if not m or m.group(1) != "run_shell_command":
        return None
    # Gemini matches the text in brackets as a prefix of the command.
    return _shell_rule(None if m.group(2) is None else m.group(2).strip() + " *", powershell=False)


class _Matcher:
    """Lets a caller keep writing `X.match(rule)` as it did when X was one regex."""

    @staticmethod
    def match(rule: str) -> str | None:
        return risky_allow_rule(rule)


MATCHER = _Matcher()
