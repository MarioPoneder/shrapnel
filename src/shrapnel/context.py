"""What a reader needs to know about the machine it is scanning."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .model import Finding, Severity
from .util import PathDisplay


# Environment variables that point at the current user's own files.
_OWN_HOME_VARIABLES = {
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR",
    "CODEX_HOME", "CLOUDSDK_CONFIG", "GH_CONFIG_DIR", "AWS_SHARED_CREDENTIALS_FILE", "KUBECONFIG", "DOCKER_CONFIG",
}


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

    def managed_dirs(self) -> list[Path]:
        """Where Claude Code looks for managed-settings.json, managed-settings.d and managed-mcp.json."""
        if self.platform == "darwin":
            return [Path("/Library/Application Support/ClaudeCode")]
        if self.windows:
            # C:\Program Files\ClaudeCode. Claude Code no longer reads the older C:\ProgramData\ClaudeCode.
            return [Path(self.env("ProgramFiles") or r"C:\Program Files") / "ClaudeCode"]
        return [Path("/etc/claude-code")]

    def claude_dir(self) -> Path:
        """Claude Code's own folder: CLAUDE_CONFIG_DIR when set, otherwise ~/.claude."""
        chosen = self.env("CLAUDE_CONFIG_DIR")
        return Path(chosen) if chosen else self.home / ".claude"

    def claude_json(self) -> Path:
        """~/.claude.json. With CLAUDE_CONFIG_DIR set, Claude Code keeps it inside that folder."""
        chosen = self.env("CLAUDE_CONFIG_DIR")
        return Path(chosen) / ".claude.json" if chosen else self.home / ".claude.json"

    def app_data(self, *parts: str) -> Path:
        """A per-user application folder: %APPDATA% on Windows, Application Support on macOS, XDG config elsewhere."""
        if self.windows:
            base = Path(self.env("APPDATA")) if self.env("APPDATA") else self.home / "AppData" / "Roaming"
        elif self.platform == "darwin":
            base = self.home / "Library" / "Application Support"
        else:
            base = Path(self.env("XDG_CONFIG_HOME")) if self.env("XDG_CONFIG_HOME") else self.home / ".config"
        return base.joinpath(*parts)
