"""Command-line interface for http-security-header-checker."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .evaluator import TargetReport, evaluate_headers
from .fetcher import DEFAULT_USER_AGENT, FetchError, fetch_headers
from .reporting import render_report, write_report

AUTHORIZED_USE_NOTICE = (
    "AUTHORIZED USE ONLY: Only inspect HTTP endpoints that you own or have "
    "explicit written authorization to assess."
)


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid float value: '{value}'") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("Timeout must be greater than 0.")
    return parsed


def _score_threshold(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid integer score: '{value}'") from exc
    if not 0 <= parsed <= 100:
        raise argparse.ArgumentTypeError("--fail-below must be between 0 and 100.")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="http-header-checker",
        description=(
            "Audit HTTP security headers, flag weak directives and information-disclosure "
            "headers, and compute an overall security score (0-100) and grade (A-F)."
        ),
        epilog=AUTHORIZED_USE_NOTICE,
    )
    parser.add_argument(
        "urls",
        nargs="*",
        help="One or more authorized target URLs (e.g., https://example.com).",
    )
    parser.add_argument(
        "--targets-file",
        metavar="PATH",
        help="Path to a text file with one target URL per line (# comments and blank lines ignored).",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        help="HTTP request timeout in seconds (default: 10.0).",
    )
    parser.add_argument(
        "--method",
        type=str.upper,
        choices=["GET", "HEAD"],
        default="GET",
        help="HTTP request method to use (default: GET).",
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="Do not follow HTTP 3xx redirects; evaluate the initial response directly.",
    )
    parser.add_argument(
        "--user-agent",
        default=DEFAULT_USER_AGENT,
        help=f"Custom User-Agent header (default: {DEFAULT_USER_AGENT}).",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output report format (default: table).",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Write the formatted report to a file instead of stdout.",
    )
    parser.add_argument(
        "--fail-below",
        type=_score_threshold,
        metavar="SCORE",
        help="Exit with code 1 if any checked target scores below SCORE (0-100).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def load_targets_file(path: str | Path) -> list[str]:
    """Read target URLs from a file, ignoring blank lines and '#' comments."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Targets file not found: {file_path}")

    targets: list[str] = []
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(line)
    return targets


def check_target(
    url: str,
    *,
    method: str,
    timeout: float,
    follow_redirects: bool,
    user_agent: str,
) -> TargetReport:
    """Fetch and evaluate headers for a single target URL, capturing FetchError cleanly."""
    try:
        fetched = fetch_headers(
            url,
            method=method,
            timeout=timeout,
            follow_redirects=follow_redirects,
            user_agent=user_agent,
        )
    except FetchError as exc:
        return TargetReport(url=url, method=method, error=str(exc))

    return evaluate_headers(
        fetched.raw_headers if fetched.raw_headers else fetched.headers,
        url=fetched.url,
        final_url=fetched.final_url,
        status_code=fetched.status_code,
        method=fetched.method,
        redirect_chain=fetched.redirect_chain,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    targets: list[str] = list(args.urls)
    if args.targets_file:
        try:
            targets.extend(load_targets_file(args.targets_file))
        except OSError as exc:
            parser.error(str(exc))

    if not targets:
        parser.error("Provide at least one target URL or use --targets-file <path>.")

    reports = [
        check_target(
            target,
            method=args.method,
            timeout=args.timeout,
            follow_redirects=not args.no_redirects,
            user_agent=args.user_agent,
        )
        for target in targets
    ]

    rendered = render_report(reports, args.output_format)
    if args.output:
        try:
            write_report(rendered, args.output)
        except OSError as exc:
            print(f"Error writing output file '{args.output}': {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)

    has_fetch_error = any(report.error is not None for report in reports)
    if has_fetch_error:
        return 1

    if args.fail_below is not None:
        if any((report.score or 0) < args.fail_below for report in reports):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
