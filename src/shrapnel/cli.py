"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .context import ScanContext
from .model import Severity
from .report import diff, render_markdown, render_text
from .scan import run


def _prepare_streams() -> None:
    """Make sure printing a report cannot fail on a character the stream cannot encode.

    A redirected or piped stream on Windows uses the legacy code page (cp1252 in western
    Europe), where a server name in Japanese raises UnicodeEncodeError and the scan dies with a
    traceback instead of a report. Such a stream is switched to UTF-8, which is also what `-o`
    writes. An encoding the user chose with PYTHONIOENCODING is kept. In every case a
    character that still cannot be encoded, such as a lone surrogate from a JSON escape, is
    written as a backslash escape instead of raising.
    """
    chosen = os.environ.get("PYTHONIOENCODING")
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        try:
            if encoding != "utf8" and not chosen:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                reconfigure(errors="backslashreplace")
        except (OSError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _prepare_streams()
    parser = argparse.ArgumentParser(
        prog="shrapnel",
        description="Show what the AI coding agents on this machine could reach if an injected instruction steered them.",
    )
    parser.add_argument("--version", action="version", version=f"shrapnel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan agent configuration and print a report")
    scan.add_argument("project", nargs="?", default=".", help="project folder to include (default: current folder)")
    scan.add_argument("--no-project", action="store_true", help="scan only user-level configuration")
    scan.add_argument("--home", type=Path, help="home folder to scan (default: yours)")
    scan.add_argument("-v", "--verbose", action="store_true", help="full report with details and fixes (Markdown)")
    scan.add_argument("--format", choices=["text", "md", "json"], default="text",
                      help="text: short summary (default); md: full Markdown report; json: everything")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        help="exit with status 1 if any finding is at or above this severity (for CI)",
    )

    d = sub.add_parser("diff", help="compare two JSON reports")
    d.add_argument("old", type=Path)
    d.add_argument("new", type=Path)

    args = parser.parse_args(argv)

    if args.command == "diff":
        old = json.loads(args.old.read_text(encoding="utf-8"))
        new = json.loads(args.new.read_text(encoding="utf-8"))
        sys.stdout.write(diff(old, new))
        return 0

    project = None if args.no_project else Path(args.project)
    ctx = ScanContext.from_env(home=args.home, project=project)
    report = run(ctx)
    if args.format == "json":
        text = json.dumps(report.to_dict(), indent=2) + "\n"
    elif args.format == "md" or args.verbose:
        text = render_markdown(report)
    else:
        text = render_text(report)
    if args.output:
        try:
            # Always UTF-8, whatever the console uses. backslashreplace for the same reason as above.
            args.output.write_text(text, encoding="utf-8", errors="backslashreplace")
        except OSError as e:
            print(f"shrapnel: cannot write {args.output}: {e.strerror or e}", file=sys.stderr)
            return 2
        print(f"Wrote {args.output} ({len(report.findings)} findings)", file=sys.stderr)
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
