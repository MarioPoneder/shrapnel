"""What a reader needs to know about the machine it is scanning."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .model import Finding, Severity
from .util import PathDisplay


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
        return cls(
            home=given.resolve(),
            project=project.resolve() if project else None,
            environ=dict(os.environ),
            home_aliases=[given],
        )

    def add(self, rule: str, severity: Severity, agent: str, title: str, detail: str, source: Path | str = "") -> None:
        src = self.show(source) if source else ""
        self.findings.append(Finding(rule, severity, agent, title, detail, src))

    def managed_dirs(self) -> list[Path]:
        if self.platform == "darwin":
            return [Path("/Library/Application Support/ClaudeCode")]
        if self.platform.startswith("win"):
            return [Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ClaudeCode"]
        return [Path("/etc/claude-code")]
