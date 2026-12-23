"""Report formatting (table, JSON, CSV) for HTTP security header audit results."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import __version__
from .evaluator import TargetReport

SUPPORTED_FORMATS: frozenset[str] = frozenset({"table", "json", "csv"})


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return f"{text[: max_len - 3]}..."


def _format_ascii_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(col) for col in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    def render_row(cells: list[str]) -> str:
        return "| " + " | ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(cells)) + " |"

    separator = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    lines = [separator, render_row(headers), separator]
    for row in rows:
        lines.append(render_row(row))
    lines.append(separator)
    return "\n".join(lines)


def format_table(reports: Sequence[TargetReport]) -> str:
    """Render target reports as a human-readable ASCII table report."""
    sections: list[str] = []

    for report in reports:
        lines: list[str] = []
        lines.append("=" * 88)
        lines.append(f"Target: {report.url}")

        if report.error:
            lines.append(f"Error:  {report.error}")
            sections.append("\n".join(lines))
            continue

        if report.final_url and report.final_url != report.url:
            lines.append(f"Final:  {report.final_url}")
        if report.redirect_chain:
            lines.append(f"Redirects: {len(report.redirect_chain)}")
            for hop in report.redirect_chain:
                lines.append(f"  - {hop}")

        lines.append(
            f"HTTP {report.status_code} ({report.method}) | "
            f"Score: {report.score}/100 | Grade: {report.grade}"
        )
        lines.append("")

        table_rows: list[list[str]] = []
        for finding in report.headers:
            val_display = _truncate(finding.value, 36) if finding.value is not None else "<missing>"
            detail = finding.message
            if finding.status != "pass" and finding.remediation:
                detail = f"{finding.message} Remediation: {finding.remediation}"
            table_rows.append(
                [
                    finding.header,
                    finding.status.upper(),
                    val_display,
                    _truncate(detail, 78),
                ]
            )

        lines.append(
            _format_ascii_table(
                ["Header", "Status", "Value", "Assessment"],
                table_rows,
            )
        )

        lines.append("")
        if report.info_disclosure:
            lines.append("Information Disclosure Warnings:")
            for disc in report.info_disclosure:
                lines.append(
                    f"  [WARN] {disc.header}: {disc.value} - {disc.remediation}"
                )
        else:
            lines.append("Information Disclosure Warnings: None detected")

        sections.append("\n".join(lines))

    if len(reports) > 1:
        successful = [r for r in reports if r.error is None and r.score is not None]
        failed = len(reports) - len(successful)
        avg_score = (
            round(sum(r.score for r in successful if r.score is not None) / len(successful), 1)
            if successful
            else 0.0
        )
        summary_lines = [
            "=" * 88,
            f"Summary: {len(reports)} target(s) checked | "
            f"{len(successful)} succeeded | {failed} failed | "
            f"Average score: {avg_score}/100",
        ]
        sections.append("\n".join(summary_lines))

    return "\n\n".join(sections) + "\n"


def format_json(reports: Sequence[TargetReport]) -> str:
    """Render target reports as formatted JSON."""
    successful = [r for r in reports if r.error is None and r.score is not None]
    avg_score = (
        round(sum(r.score for r in successful if r.score is not None) / len(successful), 2)
        if successful
        else None
    )
    payload = {
        "tool": "http-header-checker",
        "version": __version__,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_targets": len(reports),
            "succeeded": len(successful),
            "failed": len(reports) - len(successful),
            "average_score": avg_score,
        },
        "results": [report.to_dict() for report in reports],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_csv(reports: Sequence[TargetReport]) -> str:
    """Render target reports as flat CSV rows (headers, info disclosure, and errors)."""
    fieldnames = [
        "url",
        "final_url",
        "status_code",
        "method",
        "score",
        "grade",
        "category",
        "header",
        "status",
        "value",
        "message",
        "remediation",
        "error",
    ]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()

    for report in reports:
        if report.error:
            writer.writerow(
                {
                    "url": report.url,
                    "final_url": "",
                    "status_code": "",
                    "method": report.method,
                    "score": "",
                    "grade": "",
                    "category": "error",
                    "header": "",
                    "status": "error",
                    "value": "",
                    "message": "",
                    "remediation": "",
                    "error": report.error,
                }
            )
            continue

        for finding in report.headers:
            writer.writerow(
                {
                    "url": report.url,
                    "final_url": report.final_url or "",
                    "status_code": report.status_code if report.status_code is not None else "",
                    "method": report.method,
                    "score": report.score if report.score is not None else "",
                    "grade": report.grade or "",
                    "category": "security_header",
                    "header": finding.header,
                    "status": finding.status,
                    "value": finding.value if finding.value is not None else "",
                    "message": finding.message,
                    "remediation": finding.remediation,
                    "error": "",
                }
            )

        for disc in report.info_disclosure:
            writer.writerow(
                {
                    "url": report.url,
                    "final_url": report.final_url or "",
                    "status_code": report.status_code if report.status_code is not None else "",
                    "method": report.method,
                    "score": report.score if report.score is not None else "",
                    "grade": report.grade or "",
                    "category": "info_disclosure",
                    "header": disc.header,
                    "status": disc.status,
                    "value": disc.value,
                    "message": disc.message,
                    "remediation": disc.remediation,
                    "error": "",
                }
            )

    return buffer.getvalue()


def render_report(reports: Sequence[TargetReport], output_format: str) -> str:
    """Dispatch rendering to the requested report format."""
    fmt = output_format.lower()
    if fmt == "table":
        return format_table(reports)
    if fmt == "json":
        return format_json(reports)
    if fmt == "csv":
        return format_csv(reports)
    raise ValueError(f"Unsupported output format: {output_format!r}")


def write_report(content: str, output_path: str | Path) -> Path:
    """Write formatted report content to disk using UTF-8 encoding."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
