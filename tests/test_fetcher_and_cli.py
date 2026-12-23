"""Integration tests for HTTP fetcher and CLI against a local synthetic HTTP server."""

from __future__ import annotations

import csv
import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.append(_SRC_DIR)

from http_security_header_checker import __version__
from http_security_header_checker.cli import main
from http_security_header_checker.fetcher import FetchError, fetch_headers


class SyntheticSecurityHandler(BaseHTTPRequestHandler):
    """Local synthetic HTTP handler with deterministic security header scenarios."""

    last_user_agent: ClassVar[str] = ""
    last_method: ClassVar[str] = ""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        # Suppress test server access logs during unittest execution.
        return

    def _send_status_without_default_server(self, code: int) -> None:
        """Write HTTP status line and Date header without Python's default Server header."""
        self.send_response_only(code)
        self.send_header("Date", self.date_time_string())

    def _finish_body(self, body: bytes, *, send_body: bool) -> None:
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def _handle_request(self, *, send_body: bool) -> None:
        SyntheticSecurityHandler.last_user_agent = self.headers.get("User-Agent", "")
        SyntheticSecurityHandler.last_method = self.command

        if self.path == "/secure":
            self._send_status_without_default_server(200)
            self.send_header(
                "Strict-Transport-Security",
                "max-age=63072000; includeSubDomains; preload",
            )
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self._finish_body(b"secure ok", send_body=send_body)
            return

        if self.path == "/multi-csp":
            self._send_status_without_default_server(200)
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Content-Security-Policy", "script-src 'unsafe-inline'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=(), camera=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self._finish_body(b"multi csp", send_body=send_body)
            return

        if self.path == "/insecure":
            self._send_status_without_default_server(200)
            self.send_header("Server", "SyntheticHTTP/1.2.3")
            self.send_header("X-Powered-By", "PHP/8.1.0")
            self._finish_body(b"insecure page", send_body=send_body)
            return

        if self.path == "/weak":
            self._send_status_without_default_server(200)
            self.send_header("Strict-Transport-Security", "max-age=60")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self' *; script-src 'self' 'unsafe-inline'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "unsafe-url")
            self.send_header("Permissions-Policy", "camera=*, microphone=*")
            self.send_header("Cross-Origin-Opener-Policy", "unsafe-none")
            self.send_header("Cross-Origin-Resource-Policy", "same-site")
            self._finish_body(b"weak config", send_body=send_body)
            return

        if self.path == "/redirect":
            self._send_status_without_default_server(302)
            self.send_header("Location", "/secure")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/loop-a":
            self._send_status_without_default_server(302)
            self.send_header("Location", "/loop-b")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/loop-b":
            self._send_status_without_default_server(302)
            self.send_header("Location", "/loop-a")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/not-found":
            self._send_status_without_default_server(404)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Server", "SyntheticErr/1.0")
            self._finish_body(b"not found", send_body=send_body)
            return

        if self.path == "/server-error":
            self._send_status_without_default_server(500)
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Permissions-Policy", "geolocation=(), camera=()")
            self.send_header("X-Powered-By", "SyntheticFramework/2.0")
            self._finish_body(b"internal error", send_body=send_body)
            return

        self._send_status_without_default_server(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_request(send_body=False)


class TestLocalServerAndCLI(unittest.TestCase):
    server: ClassVar[ThreadingHTTPServer]
    thread: ClassVar[threading.Thread]
    base_url: ClassVar[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SyntheticSecurityHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def _run_cli(self, args: list[str]) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            try:
                code = main(args)
            except SystemExit as exc:
                code = int(exc.code) if isinstance(exc.code, int) else 1
        return code, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_secure_endpoint_plain_http_downgrades_hsts(self) -> None:
        code, stdout, stderr = self._run_cli(
            [f"{self.base_url}/secure", "--format", "json"]
        )
        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        result = payload["results"][0]
        self.assertEqual(result["status_code"], 200)
        # Over plain http://, HSTS receives 0/15 warn credit (85/100 Grade B max)
        self.assertEqual(result["score"], 85)
        self.assertEqual(result["grade"], "B")
        self.assertEqual(result["info_disclosure"], [])
        by_name = {h["header"]: h for h in result["headers"]}
        self.assertEqual(by_name["Strict-Transport-Security"]["status"], "warn")
        self.assertEqual(by_name["Strict-Transport-Security"]["points"], 0.0)
        self.assertIn("plain HTTP", by_name["Strict-Transport-Security"]["message"])
        for header_name, finding in by_name.items():
            if header_name != "Strict-Transport-Security":
                self.assertEqual(finding["status"], "pass", header_name)

    def test_multiple_csp_headers_live_server_exact_attribution(self) -> None:
        fetched = fetch_headers(f"{self.base_url}/multi-csp")
        csp_raw = [
            val for key, val in fetched.raw_headers if key.lower() == "content-security-policy"
        ]
        self.assertEqual(csp_raw, ["default-src 'self'", "script-src 'unsafe-inline'"])

        code, stdout, stderr = self._run_cli(
            [f"{self.base_url}/multi-csp", "--format", "json"]
        )
        self.assertEqual(code, 0, stderr)
        result = json.loads(stdout)["results"][0]
        csp = next(h for h in result["headers"] if h["header"] == "Content-Security-Policy")
        self.assertEqual(csp["status"], "warn")
        self.assertIn("script-src uses 'unsafe-inline'", csp["message"])
        self.assertNotIn("default-src uses 'unsafe-inline'", csp["message"])

    def test_insecure_endpoint_info_disclosure_and_score_zero(self) -> None:
        code, stdout, _ = self._run_cli(
            [f"{self.base_url}/insecure", "--format", "json"]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)["results"][0]
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["grade"], "F")
        self.assertTrue(all(h["status"] == "missing" for h in result["headers"]))
        disclosed = {item["header"]: item["value"] for item in result["info_disclosure"]}
        self.assertEqual(disclosed["Server"], "SyntheticHTTP/1.2.3")
        self.assertEqual(disclosed["X-Powered-By"], "PHP/8.1.0")

    def test_weak_endpoint_flags_weak_configs_and_wildcard_permissions(self) -> None:
        code, stdout, _ = self._run_cli(
            [f"{self.base_url}/weak", "--format", "json"]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)["results"][0]
        by_name = {h["header"]: h for h in result["headers"]}
        self.assertEqual(by_name["Strict-Transport-Security"]["status"], "warn")
        self.assertEqual(by_name["Strict-Transport-Security"]["points"], 0.0)
        self.assertEqual(by_name["Content-Security-Policy"]["status"], "warn")
        self.assertEqual(by_name["Referrer-Policy"]["status"], "warn")
        self.assertEqual(by_name["Permissions-Policy"]["status"], "warn")
        self.assertIn("camera=*", by_name["Permissions-Policy"]["message"])
        self.assertIn("microphone=*", by_name["Permissions-Policy"]["message"])
        self.assertEqual(by_name["Cross-Origin-Opener-Policy"]["status"], "warn")
        self.assertEqual(by_name["X-Content-Type-Options"]["status"], "pass")
        self.assertGreater(result["score"], 0)
        self.assertLess(result["score"], 70)

    def test_redirect_followed_by_default(self) -> None:
        code, stdout, _ = self._run_cli(
            [f"{self.base_url}/redirect", "--format", "json"]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)["results"][0]
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["final_url"], f"{self.base_url}/secure")
        self.assertEqual(len(result["redirect_chain"]), 1)
        self.assertEqual(result["score"], 85)

    def test_redirect_loop_terminates_cleanly_with_error(self) -> None:
        with self.assertRaises(FetchError) as ctx:
            fetch_headers(f"{self.base_url}/loop-a", timeout=3.0)
        self.assertIn("loop", str(ctx.exception).lower())

        code, stdout, _ = self._run_cli(
            [f"{self.base_url}/loop-a", "--timeout", "3.0", "--format", "json"]
        )
        self.assertEqual(code, 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["summary"]["failed"], 1)
        self.assertIsNotNone(payload["results"][0]["error"])
        self.assertIn("loop", payload["results"][0]["error"].lower())

    def test_no_redirects_evaluates_302_response(self) -> None:
        code, stdout, _ = self._run_cli(
            [f"{self.base_url}/redirect", "--no-redirects", "--format", "json"]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)["results"][0]
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(result["final_url"], f"{self.base_url}/redirect")
        self.assertEqual(result["redirect_chain"], [])
        self.assertEqual(result["score"], 0)

    def test_http_404_and_500_error_responses_evaluated_gracefully(self) -> None:
        code, stdout, stderr = self._run_cli(
            [
                f"{self.base_url}/not-found",
                f"{self.base_url}/server-error",
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, 0, stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["summary"]["succeeded"], 2)
        self.assertEqual(payload["summary"]["failed"], 0)

        res_404, res_500 = payload["results"]
        self.assertEqual(res_404["status_code"], 404)
        self.assertIsNone(res_404["error"])
        by_404 = {h["header"]: h for h in res_404["headers"]}
        self.assertEqual(by_404["X-Content-Type-Options"]["status"], "pass")
        self.assertEqual(by_404["X-Frame-Options"]["status"], "pass")
        self.assertEqual(by_404["Referrer-Policy"]["status"], "pass")
        self.assertEqual(res_404["info_disclosure"][0]["header"], "Server")

        self.assertEqual(res_500["status_code"], 500)
        self.assertIsNone(res_500["error"])
        by_500 = {h["header"]: h for h in res_500["headers"]}
        self.assertEqual(by_500["Content-Security-Policy"]["status"], "pass")
        self.assertEqual(by_500["X-Content-Type-Options"]["status"], "pass")
        self.assertEqual(by_500["Permissions-Policy"]["status"], "pass")
        self.assertEqual(res_500["info_disclosure"][0]["header"], "X-Powered-By")

    def test_head_method_and_custom_user_agent(self) -> None:
        custom_ua = "SecurityAuditBot/2.0"
        code, stdout, _ = self._run_cli(
            [
                f"{self.base_url}/secure",
                "--method",
                "HEAD",
                "--user-agent",
                custom_ua,
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, 0)
        result = json.loads(stdout)["results"][0]
        self.assertEqual(result["method"], "HEAD")
        self.assertEqual(result["score"], 85)
        self.assertEqual(SyntheticSecurityHandler.last_method, "HEAD")
        self.assertEqual(SyntheticSecurityHandler.last_user_agent, custom_ua)

    def test_table_and_csv_formats_and_output_file(self) -> None:
        code_tbl, out_tbl, _ = self._run_cli(
            [f"{self.base_url}/secure", "--format", "table"]
        )
        self.assertEqual(code_tbl, 0)
        self.assertIn("Score: 85/100 | Grade: B", out_tbl)
        self.assertIn("Strict-Transport-Security", out_tbl)

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "audit.csv"
            code_csv, out_csv, _ = self._run_cli(
                [
                    f"{self.base_url}/secure",
                    f"{self.base_url}/insecure",
                    "--format",
                    "csv",
                    "--output",
                    str(csv_path),
                ]
            )
            self.assertEqual(code_csv, 0)
            self.assertEqual(out_csv, "")
            self.assertTrue(csv_path.is_file())
            rows = list(csv.DictReader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
            # 8 headers for /secure + 8 headers + 2 info disclosure for /insecure = 18 rows
            self.assertEqual(len(rows), 18)

    def test_targets_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            targets_file = Path(tmpdir) / "targets.txt"
            targets_file.write_text(
                f"# Authorized local test targets\n\n"
                f"{self.base_url}/secure\n"
                f"{self.base_url}/weak\n",
                encoding="utf-8",
            )
            code, stdout, _ = self._run_cli(
                ["--targets-file", str(targets_file), "--format", "json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(stdout)
            self.assertEqual(payload["summary"]["total_targets"], 2)
            self.assertEqual(payload["results"][0]["score"], 85)
            self.assertLess(payload["results"][1]["score"], 85)

    def test_fail_below_gate_exit_codes(self) -> None:
        code_pass, _, _ = self._run_cli(
            [f"{self.base_url}/secure", "--fail-below", "80"]
        )
        self.assertEqual(code_pass, 0)

        code_fail_plain_http, _, _ = self._run_cli(
            [f"{self.base_url}/secure", "--fail-below", "90"]
        )
        self.assertEqual(code_fail_plain_http, 1)

        code_fail, _, _ = self._run_cli(
            [f"{self.base_url}/weak", "--fail-below", "80"]
        )
        self.assertEqual(code_fail, 1)

    def test_invalid_url_and_connection_error_handling(self) -> None:
        with self.assertRaises(FetchError):
            fetch_headers("ftp://example.com")
        with self.assertRaises(FetchError):
            fetch_headers("not-a-valid-url")

        # Reserve an unused ephemeral port on localhost and immediately close it
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]

        code, stdout, _ = self._run_cli(
            [
                "ftp://example.com",
                f"http://127.0.0.1:{closed_port}/",
                "--timeout",
                "1.5",
                "--format",
                "json",
            ]
        )
        self.assertEqual(code, 1)
        payload = json.loads(stdout)
        self.assertEqual(payload["summary"]["failed"], 2)
        self.assertIsNotNone(payload["results"][0]["error"])
        self.assertIsNotNone(payload["results"][1]["error"])

    def test_help_and_version(self) -> None:
        code, stdout, _ = self._run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("AUTHORIZED USE ONLY", stdout)

        ver_code, ver_out, _ = self._run_cli(["--version"])
        self.assertEqual(ver_code, 0)
        self.assertIn(__version__, ver_out)


if __name__ == "__main__":
    unittest.main()
