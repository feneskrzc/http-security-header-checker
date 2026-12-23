"""Unit tests for table, JSON, and CSV report formatters."""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from http_security_header_checker.evaluator import TargetReport, evaluate_headers
from http_security_header_checker.reporting import (
    format_csv,
    format_json,
    format_table,
    render_report,
    write_report,
)


class TestReporting(unittest.TestCase):
    def setUp(self) -> None:
        self.ok_report = evaluate_headers(
            {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "Server": "TestServer/1.0",
            },
            url="https://example.com/app",
            final_url="https://example.com/app",
            status_code=200,
            method="GET",
        )
        self.err_report = TargetReport(
            url="http://192.0.2.1:9999/",
            method="GET",
            error="Failed to fetch 'http://192.0.2.1:9999/': timed out",
        )

    def test_format_table_contains_expected_sections(self) -> None:
        output = format_table([self.ok_report, self.err_report])
        self.assertIn("Target: https://example.com/app", output)
        self.assertIn("Strict-Transport-Security", output)
        self.assertIn("Information Disclosure Warnings:", output)
        self.assertIn("Server: TestServer/1.0", output)
        self.assertIn("Error:  Failed to fetch", output)
        self.assertIn("Summary: 2 target(s) checked", output)

    def test_format_json_structure(self) -> None:
        raw = format_json([self.ok_report, self.err_report])
        data = json.loads(raw)
        self.assertEqual(data["tool"], "http-header-checker")
        self.assertEqual(data["summary"]["total_targets"], 2)
        self.assertEqual(data["summary"]["succeeded"], 1)
        self.assertEqual(data["summary"]["failed"], 1)
        self.assertEqual(len(data["results"]), 2)
        self.assertEqual(len(data["results"][0]["headers"]), 8)
        self.assertEqual(len(data["results"][0]["info_disclosure"]), 1)
        self.assertIsNotNone(data["results"][1]["error"])

    def test_format_csv_rows(self) -> None:
        raw = format_csv([self.ok_report, self.err_report])
        rows = list(csv.DictReader(io.StringIO(raw)))
        # 8 security headers + 1 info disclosure + 1 error row = 10 rows
        self.assertEqual(len(rows), 10)
        categories = [row["category"] for row in rows]
        self.assertEqual(categories.count("security_header"), 8)
        self.assertEqual(categories.count("info_disclosure"), 1)
        self.assertEqual(categories.count("error"), 1)

    def test_render_report_invalid_format_raises(self) -> None:
        with self.assertRaises(ValueError):
            render_report([self.ok_report], "xml")

    def test_write_report_creates_parent_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "nested" / "report.json"
            written = write_report(format_json([self.ok_report]), out_file)
            self.assertEqual(written, out_file)
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["total_targets"], 1)


if __name__ == "__main__":
    unittest.main()
