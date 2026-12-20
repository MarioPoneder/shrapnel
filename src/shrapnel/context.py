"""What a reader needs to know about the machine it is scanning."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from functools import cache

from .model import Finding, Severity
from .util import PathDisplay


# Environment variables that point at the current user's own files.
_OWN_HOME_VARIABLES = {
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR",
    "CODEX_HOME", "CLOUDSDK_CONFIG", "GH_CONFIG_DIR", "AWS_SHARED_CREDENTIALS_FILE", "KUBECONFIG", "DOCKER_CONFIG",
}


@cache
def _windows_program_files() -> Path | None:
    """The Program Files folder from the registry, or None when not running on Windows.

    The registry value is set by Windows setup and needs administrator rights to change.
    The 64-bit view is asked for, so a 32-bit Python does not get "Program Files (x86)".
    """
    if os.name != "nt":
        return None
    try:
        import winreg

        access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion", 0, access) as key:
            value, _ = winreg.QueryValueEx(key, "ProgramFilesDir")
        if isinstance(value, str) and value:
            return Path(value)
    except (ImportError, OSError):
        pass
    return Path(r"C:\Program Files")


@dataclass
class ScanContext:
    home: Path
    project: Path | None
    environ: dict[str, str]
    platform: str = sys.platform
    # (path, reason) for each config file that exists but could not be read. Filled by run().
    unreadable: list[tuple[Path, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # Other spellings of the home folder, such as its path before symlinks were resolved.
    home_aliases: list[Path] = field(default_factory=list)

    # The Program Files folder to trust instead of asking Windows. For tests.
    fixed_program_files: Path | None = None
    # Names of location overrides the current pass does not follow. See readings.scan_all().
    ignored: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.show = PathDisplay(self.home, self.project, self.home_aliases)

    @classmethod
    def from_env(cls, home: Path | None = None, project: Path | None = None) -> "ScanContext":
        given = (home or Path.home()).absolute()
        environ = dict(os.environ)
        if home is not None:
            # Another home was asked for. Variables that say where this user's files are would
            # lead the scan back out of it, so they are left behind.
            environ = {k: v for k, v in environ.items() if k.upper() not in _OWN_HOME_VARIABLES}
        return cls(
            home=given.resolve(),
            project=project.resolve() if project else None,
            environ=environ,
            home_aliases=[given],
        )

    def add(self, rule: str, severity: Severity, agent: str, title: str, detail: str, source: Path | str = "") -> None:
        src = self.show(source) if source else ""
        self.findings.append(Finding(rule, severity, agent, title, detail, src))

    def env(self, name: str) -> str:
        """An environment variable, or "". Windows names are found whatever their case."""
        value = self.environ.get(name) or self.environ.get(name.upper())
        if value is None and self.windows:
            value = next((v for k, v in self.environ.items() if k.upper() == name.upper()), None)
        return value or ""

    @property
    def windows(self) -> bool:
        return self.platform.startswith("win")

    def location(self, name: str) -> Path | None:
        """A folder or file that the environment variable `name` moves, when it is set and followed.

        Such a variable is set in the shell shrapnel runs in. An agent started from somewhere
        else may not see it, so no reader may use one to skip the default place: the readers
        scan both, see readings.scan_all(), and report_overrides() says which were set.
        """
        value = self.env(name)
        return Path(value) if value and name not in self.ignored else None

    def moved(self, name: str, default: Path) -> bool:
        """True when `name` is set and points somewhere other than `default`."""
        value = self.env(name)
        return bool(value) and Path(value) != default

    def managed_dirs(self) -> list[Path]:
        """Where Claude Code looks for managed-settings.json, managed-settings.d and managed-mcp.json."""
        if self.platform == "darwin":
            return [Path("/Library/Application Support/ClaudeCode")]
        if self.windows:
            # C:\Program Files\ClaudeCode. Claude Code no longer reads the older C:\ProgramData\ClaudeCode.
            fixed, named = self.program_files()
            return [(named if named is not None and "ProgramFiles" not in self.ignored else fixed) / "ClaudeCode"]
        return [Path("/etc/claude-code")]

    def program_files(self) -> tuple[Path, Path | None]:
        """The Program Files folder as Windows records it, and as %ProgramFiles% names it when that differs.

        The variable belongs to whoever started shrapnel, and managed settings outrank every
        other file, so a folder taken from it could silence the report. The folder Windows
        itself records is used when there is one to ask, which is when shrapnel runs on
        Windows. A scan of a Windows home from another system has only the variable.
        """
        fixed = _windows_program_files() if self.fixed_program_files is None else self.fixed_program_files
        value = self.env("ProgramFiles")
        named = Path(value) if value else None
        if fixed is None:
            return named or Path(r"C:\Program Files"), None
        if named is None or str(named).rstrip("\\/").lower() == str(fixed).rstrip("\\/").lower():
            return fixed, None
        return fixed, named

    def program_files_from_env_only(self) -> bool:
        """True when %ProgramFiles% is the only thing that says where managed settings are."""
        fixed = _windows_program_files() if self.fixed_program_files is None else self.fixed_program_files
        return self.windows and fixed is None and bool(self.env("ProgramFiles"))

    def claude_dir(self) -> Path:
        """Claude Code's own folder: CLAUDE_CONFIG_DIR when set and followed, otherwise ~/.claude."""
        return self.location("CLAUDE_CONFIG_DIR") or self.home / ".claude"

    def claude_dirs(self) -> list[Path]:
        """Every folder that may be Claude Code's own: the one CLAUDE_CONFIG_DIR names, and ~/.claude."""
        chosen = self.env("CLAUDE_CONFIG_DIR")
        default = self.home / ".claude"
        return [Path(chosen), default] if chosen and Path(chosen) != default else [default]

    def claude_json(self) -> Path:
        """~/.claude.json. With CLAUDE_CONFIG_DIR set, Claude Code keeps it inside that folder."""
        chosen = self.location("CLAUDE_CONFIG_DIR")
        return chosen / ".claude.json" if chosen else self.home / ".claude.json"

    def report_override(self, agent: str, name: str, default: Path, what: str) -> None:
        """Say that an environment variable moves an agent's files, and that both places were scanned."""
        value = self.env(name)
        if not value or Path(value) == default:
            return
        self.add(
            "SH016",
            Severity.INFO,
            agent,
            f"{name} points {agent} at '{self.show(value)}' for {what}; '{self.show(default)}' was scanned as well",
            f"The variable comes from the environment shrapnel was started in. {agent} started from another "
            "shell, a desktop launcher or a service may not have it and would then read the default place. "
            "Both were scanned, and the findings of both are in this report.",
            "environment",
        )

    def app_data(self, *parts: str) -> list[Path]:
        """A per-user application folder, in every place it may be.

        %APPDATA% on Windows, Application Support on macOS, XDG config elsewhere. A variable
        that moves it adds a place to look; the default place under the home folder stays.
        """
        if self.windows:
            bases = [Path(self.env("APPDATA"))] if self.env("APPDATA") else []
            bases.append(self.home / "AppData" / "Roaming")
        elif self.platform == "darwin":
            bases = [self.home / "Library" / "Application Support"]
        else:
            bases = [Path(self.env("XDG_CONFIG_HOME"))] if self.env("XDG_CONFIG_HOME") else []
            bases.append(self.home / ".config")
        out: list[Path] = []
        for base in bases:
            if base.joinpath(*parts) not in out:
                out.append(base.joinpath(*parts))
        return out
