"""Unit tests for header evaluation, scoring, grading, and info-disclosure checks."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from http_security_header_checker.evaluator import (
    evaluate_headers,
    evaluate_info_disclosure,
    score_to_grade,
)

SECURE_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class TestEvaluator(unittest.TestCase):
    def test_best_practice_https_scores_100_grade_a(self) -> None:
        report = evaluate_headers(
            SECURE_HEADERS,
            url="https://example.com/",
            status_code=200,
        )
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(len(report.headers), 8)
        self.assertTrue(all(h.status == "pass" for h in report.headers))
        self.assertEqual(report.info_disclosure, [])

    def test_case_insensitive_header_evaluation(self) -> None:
        mixed_case = {k.lower(): v for k, v in SECURE_HEADERS.items()}
        mixed_case["X-CONTENT-TYPE-OPTIONS"] = mixed_case.pop("x-content-type-options")
        report = evaluate_headers(mixed_case, url="https://example.org/")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")

    def test_all_missing_headers_scores_zero_grade_f(self) -> None:
        report = evaluate_headers({}, url="https://example.com/")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.grade, "F")
        self.assertTrue(all(h.status == "missing" for h in report.headers))

    def test_hsts_notes_plain_http_scheme(self) -> None:
        report = evaluate_headers(SECURE_HEADERS, url="http://127.0.0.1:8080/secure")
        hsts = next(h for h in report.headers if h.header == "Strict-Transport-Security")
        self.assertEqual(hsts.status, "pass")
        self.assertIn("plain HTTP", hsts.message)

    def test_hsts_weak_max_age_and_missing_subdomains(self) -> None:
        short_hsts = dict(SECURE_HEADERS)
        short_hsts["Strict-Transport-Security"] = "max-age=60"
        r1 = evaluate_headers(short_hsts, url="https://example.com/")
        h1 = next(h for h in r1.headers if h.header == "Strict-Transport-Security")
        self.assertEqual(h1.status, "warn")
        self.assertIn("31536000", h1.message)

        no_sub = dict(SECURE_HEADERS)
        no_sub["Strict-Transport-Security"] = "max-age=31536000"
        r2 = evaluate_headers(no_sub, url="https://example.com/")
        h2 = next(h for h in r2.headers if h.header == "Strict-Transport-Security")
        self.assertEqual(h2.status, "warn")
        self.assertIn("includeSubDomains", h2.message)

        missing_age = dict(SECURE_HEADERS)
        missing_age["Strict-Transport-Security"] = "includeSubDomains"
        r3 = evaluate_headers(missing_age, url="https://example.com/")
        h3 = next(h for h in r3.headers if h.header == "Strict-Transport-Security")
        self.assertEqual(h3.status, "warn")

    def test_csp_flags_weak_directives(self) -> None:
        headers = dict(SECURE_HEADERS)
        headers["Content-Security-Policy"] = (
            "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'"
        )
        report = evaluate_headers(headers, url="https://example.com/")
        csp = next(h for h in report.headers if h.header == "Content-Security-Policy")
        self.assertEqual(csp.status, "warn")
        self.assertIn("unsafe-inline", csp.message)
        self.assertIn("unsafe-eval", csp.message)
        self.assertIn("wildcard '*'", csp.message)

    def test_x_content_type_options_validation(self) -> None:
        headers = dict(SECURE_HEADERS)
        headers["X-Content-Type-Options"] = "sniff"
        report = evaluate_headers(headers, url="https://example.com/")
        xcto = next(h for h in report.headers if h.header == "X-Content-Type-Options")
        self.assertEqual(xcto.status, "warn")

    def test_x_frame_options_recognizes_csp_frame_ancestors(self) -> None:
        headers = dict(SECURE_HEADERS)
        del headers["X-Frame-Options"]
        report = evaluate_headers(headers, url="https://example.com/")
        xfo = next(h for h in report.headers if h.header == "X-Frame-Options")
        self.assertEqual(xfo.status, "pass")
        self.assertIn("frame-ancestors", xfo.message)

        # Wildcard frame-ancestors should warn
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors *"
        report_wild = evaluate_headers(headers, url="https://example.com/")
        xfo_wild = next(h for h in report_wild.headers if h.header == "X-Frame-Options")
        self.assertEqual(xfo_wild.status, "warn")

    def test_referrer_policy_strong_vs_weak(self) -> None:
        for strong in (
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "no-referrer-when-downgrade, strict-origin-when-cross-origin",
        ):
            headers = dict(SECURE_HEADERS)
            headers["Referrer-Policy"] = strong
            report = evaluate_headers(headers, url="https://example.com/")
            rp = next(h for h in report.headers if h.header == "Referrer-Policy")
            self.assertEqual(rp.status, "pass", f"Expected pass for {strong}")

        headers = dict(SECURE_HEADERS)
        headers["Referrer-Policy"] = "unsafe-url"
        report = evaluate_headers(headers, url="https://example.com/")
        rp = next(h for h in report.headers if h.header == "Referrer-Policy")
        self.assertEqual(rp.status, "warn")
        self.assertEqual(rp.points, 0.0)
        self.assertIn("unsafe-url", rp.message)

    def test_coop_and_corp_validation(self) -> None:
        headers = dict(SECURE_HEADERS)
        headers["Cross-Origin-Opener-Policy"] = "unsafe-none"
        headers["Cross-Origin-Resource-Policy"] = "invalid-value"
        report = evaluate_headers(headers, url="https://example.com/")
        coop = next(h for h in report.headers if h.header == "Cross-Origin-Opener-Policy")
        corp = next(h for h in report.headers if h.header == "Cross-Origin-Resource-Policy")
        self.assertEqual(coop.status, "warn")
        self.assertEqual(corp.status, "warn")

    def test_info_disclosure_detection_and_score_penalty(self) -> None:
        headers = dict(SECURE_HEADERS)
        headers["Server"] = "nginx/1.24.0"
        headers["X-Powered-By"] = "Express"
        headers["X-AspNet-Version"] = "4.0.30319"

        findings = evaluate_info_disclosure(headers)
        self.assertEqual(len(findings), 3)
        self.assertEqual(
            {f.header for f in findings},
            {"Server", "X-Powered-By", "X-AspNet-Version"},
        )

        report = evaluate_headers(headers, url="https://example.com/")
        self.assertEqual(report.score, 94)  # 100 - 3 * 2 penalty
        self.assertEqual(report.grade, "A")

    def test_score_to_grade_boundaries(self) -> None:
        self.assertEqual(score_to_grade(100), "A")
        self.assertEqual(score_to_grade(90), "A")
        self.assertEqual(score_to_grade(89), "B")
        self.assertEqual(score_to_grade(80), "B")
        self.assertEqual(score_to_grade(79), "C")
        self.assertEqual(score_to_grade(70), "C")
        self.assertEqual(score_to_grade(69), "D")
        self.assertEqual(score_to_grade(60), "D")
        self.assertEqual(score_to_grade(59), "F")
        self.assertEqual(score_to_grade(0), "F")


if __name__ == "__main__":
    unittest.main()
