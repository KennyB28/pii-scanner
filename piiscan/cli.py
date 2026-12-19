"""Command line: python -m piiscan scan PATH [PATH ...]"""

import argparse
import sys
from pathlib import Path

from piiscan import __version__
from piiscan.detectors import DETECTORS
from piiscan.report import FORMATTERS
from piiscan.scanner import DEFAULT_MAX_BYTES, scan

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="piiscan",
                                description="Scan files for exposed personal data (PII).")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan files or folders")
    s.add_argument("paths", nargs="+", type=Path, help="files or folders to scan")
    s.add_argument("--format", choices=FORMATTERS, default="text", help="report format")
    s.add_argument("--out", type=Path, help="write the report to this file instead of the screen")
    s.add_argument("--only", nargs="+", choices=[d.kind for d in DETECTORS],
                   help="only look for these kinds")
    s.add_argument("--max-size-mb", type=float, default=DEFAULT_MAX_BYTES / 1024 / 1024,
                   help="skip files bigger than this (default 5)")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    missing = [str(p) for p in args.paths if not p.exists()]
    if missing:
        print(f"piiscan: path not found: {', '.join(missing)}", file=sys.stderr)
        return EXIT_ERROR

    findings = scan(args.paths, set(args.only) if args.only else None,
                    int(args.max_size_mb * 1024 * 1024))
    report = FORMATTERS[args.format](findings)
    if args.out:
        args.out.write_text(report, encoding="utf-8")
        print(f"Report written to {args.out} ({len(findings)} finding(s))")
    else:
        print(report)
    return EXIT_FOUND if findings else EXIT_CLEAN
