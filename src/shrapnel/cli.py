"""Command line entry point.

Exit status: 0 when the scan finished and nothing reached the --fail-on level. 1 when a finding
did. 2 when the scan could not be trusted to be complete: a config file could not be read, the
project or home folder is missing, a report given to `diff` is not a shrapnel report, or
shrapnel itself failed. 2 wins over 1, so a broken scan is never mistaken for a result.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .context import ScanContext
from .model import Severity
from .reading import collect_unreadable, read_json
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

    try:
        return _diff(args.old, args.new) if args.command == "diff" else _scan(args)
    except Exception:  # a bug in shrapnel must not exit 1, which means "findings"
        import traceback

        traceback.print_exc()
        return _fail("internal error; the scan did not finish. Please report it with the lines above.")


def _scan(args: argparse.Namespace) -> int:
    project = None if args.no_project else Path(args.project)
    # A mistyped folder would otherwise scan nothing and pass.
    if project is not None and not project.is_dir():
        return _fail(f"project folder not found: {project}")
    if args.home is not None and not args.home.is_dir():
        return _fail(f"home folder not found: {args.home}")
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

    if report.unreadable:
        files = len(report.unreadable)
        print(f"shrapnel: incomplete scan: {files} config file{'s' if files != 1 else ''} could not be read "
              "(rule SH015 in the report)", file=sys.stderr)
        return EXIT_INCOMPLETE
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return EXIT_FINDINGS
    return 0


EXIT_FINDINGS = 1
EXIT_INCOMPLETE = 2


def _fail(message: str) -> int:
    print(f"shrapnel: {message}", file=sys.stderr)
    return EXIT_INCOMPLETE


def _diff(old_path: Path, new_path: Path) -> int:
    reports = []
    for path in (old_path, new_path):
        problems: list = []
        with collect_unreadable(problems):
            data = read_json(path)
        if data is None:
            return _fail(f"cannot read {path}: {problems[0][1] if problems else 'no such file'}")
        reports.append(data)
    try:
        text = diff(*reports)
    except (KeyError, TypeError, ValueError, AttributeError):
        return _fail("cannot compare: one of the files is not a shrapnel JSON report")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
