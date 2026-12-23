# HTTP Security Header Checker

[![CI](https://img.shields.io/github/actions/workflow/status/feneskrzc/http-security-header-checker/ci.yml?branch=main&label=CI)](https://github.com/feneskrzc/http-security-header-checker/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Ffeneskrzc%2Fhttp-security-header-checker%2Fmain%2Fpyproject.toml)](https://github.com/feneskrzc/http-security-header-checker/blob/main/pyproject.toml)
[![License](https://img.shields.io/github/license/feneskrzc/http-security-header-checker)](https://github.com/feneskrzc/http-security-header-checker/blob/main/LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/feneskrzc/http-security-header-checker)](https://github.com/feneskrzc/http-security-header-checker/releases/latest)

A zero-dependency Python 3.11+ command-line tool for auditing HTTP security headers, identifying weak policy directives and information-disclosure headers, and computing an actionable security posture score (`0-100`) and letter grade (`A`-`F`).

> **Authorized & Ethical Use Notice**
> Only scan and inspect HTTP endpoints that you own or have explicit written authorization to assess. This tool is intended for defensive security engineering, application hardening, compliance verification, and CI/CD quality gates.

## Features

- **Zero Third-Party Dependencies**: Built exclusively with the Python 3.11+ standard library.
- **8 Core Security Headers Evaluated (Case-Insensitive)**:
  1. `Strict-Transport-Security` (HSTS) — checks presence, `max-age >= 31536000`, `includeSubDomains`, and `preload`. Per **RFC 6797 Section 8.1**, browsers ignore HSTS over plain `http://`, so plain HTTP responses with HSTS are flagged as `WARN` with `0/15` HSTS credit (capping plain HTTP targets at `85/100`, Grade `B`) until served over HTTPS.
  2. `Content-Security-Policy` (CSP) — preserves raw multi-value headers and parses each policy independently (handling both **multiple `Content-Security-Policy` response headers** and **comma-separated policies** per RFC 9110 / W3C CSP3) with exact per-directive attribution for `'unsafe-inline'`, `'unsafe-eval'`, and wildcard `*`.
  3. `X-Content-Type-Options` — verifies exact `nosniff`.
  4. `X-Frame-Options` — validates `DENY` or `SAMEORIGIN`, and recognizes modern CSP `frame-ancestors` clickjacking protection across single or multiple CSP policies.
  5. `Referrer-Policy` — validates strong policies (`no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`) and flags weak values such as `unsafe-url`.
  6. `Permissions-Policy` — validates non-empty restrictive directives (e.g., `geolocation=(), camera=(), microphone=()`) and flags overly permissive wildcard allowlists (such as `camera=*`, `microphone=*`, `geolocation=*`, or `(*)`) as `WARN` with remediation guidance.
  7. `Cross-Origin-Opener-Policy` (COOP) — validates recommended isolation values (`same-origin`, `same-origin-allow-popups`).
  8. `Cross-Origin-Resource-Policy` (CORP) — validates `same-origin`, `same-site`, or `cross-origin`.
- **Resilient HTTP Fetching**: Detects redirect loops and excessive redirect chains cleanly with an error instead of hanging, and gracefully evaluates headers returned on HTTP error responses (`404`, `500`, etc.).
- **Information-Disclosure Detection**: Flags `Server`, `X-Powered-By`, and `X-AspNet-Version` headers with remediation guidance and score penalties.
- **Scoring & Grading**: Produces per-header status (`pass`, `warn`, `missing`), actionable remediation advice, overall score (`0-100`), and letter grade (`A`-`F`).
- **Flexible Reporting & CI Integration**: Supports `table`, `json`, and `csv` output formats, `--output <file>`, batch scanning via `--targets-file`, redirect inspection (`--no-redirects`), `GET`/`HEAD` selection, custom `User-Agent`, and `--fail-below <score>` CI gates.

## Installation

Requires Python **3.11 or newer**. No external runtime dependencies are needed.

```bash
git clone https://github.com/feneskrzc/http-security-header-checker.git
cd http-security-header-checker
pip install -e .
```

After installation, the CLI is available as `http-header-checker` (or via `python -m http_security_header_checker`).

## CLI Usage

```bash
http-header-checker [OPTIONS] [URL ...]
```

### Options

| Option | Description |
| --- | --- |
| `URL ...` | One or more authorized target URLs (`http://` or `https://`) |
| `--targets-file PATH` | Read target URLs from a file (one per line; `#` comments and blank lines ignored) |
| `--timeout SECONDS` | HTTP request timeout in seconds (default: `10.0`) |
| `--method GET\|HEAD` | HTTP method to send (default: `GET`) |
| `--no-redirects` | Do not follow HTTP `3xx` redirects; inspect the initial response directly |
| `--user-agent STRING` | Custom `User-Agent` header |
| `--format table\|json\|csv` | Output report format (default: `table`) |
| `--output FILE` | Write the report to a file instead of stdout |
| `--fail-below SCORE` | Exit with status code `1` if any target scores below `SCORE` (`0-100`) |
| `--version` | Display version information |

### Examples

#### 1. Audit a local plain-HTTP endpoint (RFC 6797 HSTS downgrade shown)

```bash
http-header-checker http://127.0.0.1:8080/secure
```

Sample output (over plain `http://`, HSTS is downgraded to `WARN` with `0/15` credit; serving the exact same headers over `https://` scores `100/100 | Grade: A`):

```text
========================================================================================
Target: http://127.0.0.1:8080/secure
HTTP 200 (GET) | Score: 85/100 | Grade: B

+------------------------------+--------+--------------------------------------+--------------------------------------------------------------------------------+
| Header                       | Status | Value                                | Assessment                                                                     |
+------------------------------+--------+--------------------------------------+--------------------------------------------------------------------------------+
| Strict-Transport-Security    | WARN   | max-age=63072000; includeSubDomai... | HSTS header is ignored over plain HTTP (RFC 6797 Section 8.1); HTTPS is req... |
| Content-Security-Policy      | PASS   | default-src 'self'; script-src 's... | Content-Security-Policy is present without obvious weak directives.            |
| X-Content-Type-Options       | PASS   | nosniff                              | Correctly set to 'nosniff'.                                                    |
| X-Frame-Options              | PASS   | DENY                                 | Clickjacking protection enabled with 'DENY'. Also reinforced by CSP frame-a... |
| Referrer-Policy              | PASS   | strict-origin-when-cross-origin      | Strong referrer policy 'strict-origin-when-cross-origin' configured.           |
| Permissions-Policy           | PASS   | geolocation=(), camera=(), microp... | Permissions-Policy is configured with restrictive directives.                  |
| Cross-Origin-Opener-Policy   | PASS   | same-origin                          | Recommended COOP value 'same-origin' configured.                               |
| Cross-Origin-Resource-Policy | PASS   | same-origin                          | Valid CORP value 'same-origin' configured.                                     |
+------------------------------+--------+--------------------------------------+--------------------------------------------------------------------------------+

Information Disclosure Warnings: None detected
```

#### 2. Detect weak or missing headers and server disclosure

```bash
http-header-checker http://127.0.0.1:8080/insecure
```

Sample output:

```text
========================================================================================
Target: http://127.0.0.1:8080/insecure
HTTP 200 (GET) | Score: 0/100 | Grade: F

+------------------------------+---------+-----------+--------------------------------------------------------------------------------+
| Header                       | Status  | Value     | Assessment                                                                     |
+------------------------------+---------+-----------+--------------------------------------------------------------------------------+
| Strict-Transport-Security    | MISSING | <missing> | Header is missing. Target was accessed over plain HTTP; per RFC 6797 Sectio... |
| Content-Security-Policy      | MISSING | <missing> | Header is missing. Remediation: Define a restrictive Content-Security-Polic... |
| X-Content-Type-Options       | MISSING | <missing> | Header is missing. Remediation: Set 'X-Content-Type-Options: nosniff' to pr... |
| X-Frame-Options              | MISSING | <missing> | Header is missing and no CSP frame-ancestors directive was found. Remediati... |
| Referrer-Policy              | MISSING | <missing> | Header is missing. Remediation: Set 'Referrer-Policy: strict-origin-when-cr... |
| Permissions-Policy           | MISSING | <missing> | Header is missing. Remediation: Set 'Permissions-Policy' to disable unneede... |
| Cross-Origin-Opener-Policy   | MISSING | <missing> | Header is missing. Remediation: Set 'Cross-Origin-Opener-Policy: same-origi... |
| Cross-Origin-Resource-Policy | MISSING | <missing> | Header is missing. Remediation: Set 'Cross-Origin-Resource-Policy: same-ori... |
+------------------------------+---------+-----------+--------------------------------------------------------------------------------+

Information Disclosure Warnings:
  [WARN] Server: SyntheticHTTP/1.2.3 - Remove or suppress the 'Server' header in your web server, framework, or reverse proxy configuration.
  [WARN] X-Powered-By: PHP/8.1.0 - Remove or suppress the 'X-Powered-By' header in your web server, framework, or reverse proxy configuration.
```

#### 3. Batch audit with JSON/CSV export and CI score threshold

```bash
http-header-checker --targets-file examples/targets.txt --format json --output headers-report.json --fail-below 80
```

#### 4. Inspect redirect responses without following redirects using `HEAD`

```bash
http-header-checker https://example.com --method HEAD --no-redirects --format csv
```

## Scoring & Grading

Each of the 8 core security headers contributes weighted points summing to 100:

- `Content-Security-Policy`: 20 (each CSP header/policy parsed independently per RFC 9110 & W3C CSP3)
- `Strict-Transport-Security`: 15 (`0` points and `WARN` when served over plain `http://` per RFC 6797 Section 8.1)
- `X-Frame-Options` (or CSP `frame-ancestors`): 13
- `X-Content-Type-Options`: 12
- `Referrer-Policy`: 10
- `Permissions-Policy`: 10 (reduced to `5` points and `WARN` when wildcard allowlists like `camera=*` or `(*)` are detected)
- `Cross-Origin-Opener-Policy`: 10
- `Cross-Origin-Resource-Policy`: 10

Each detected information-disclosure header (`Server`, `X-Powered-By`, `X-AspNet-Version`) applies a 2-point penalty (scores are clamped to `0-100`).

| Score Range | Grade |
| --- | --- |
| `90 - 100` | `A` |
| `80 - 89` | `B` |
| `70 - 79` | `C` |
| `60 - 69` | `D` |
| `0 - 59` | `F` |

## Running Tests & Local Validation

All automated tests and CLI verification runs execute 100% locally against a synthetic `http.server.ThreadingHTTPServer` bound to loopback `127.0.0.1` — no external hosts are contacted, and synthetic fixtures cover multi-CSP headers, plain-HTTP vs. HTTPS HSTS evaluation, wildcard `Permissions-Policy` directives, redirect loops, and `404`/`500` error responses:

```bash
python -m unittest discover -s tests -v
```

## Project Structure

```text
http-security-header-checker/
├── .github/workflows/ci.yml
├── examples/
│   └── targets.txt
├── src/http_security_header_checker/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── evaluator.py
│   ├── fetcher.py
│   └── reporting.py
├── tests/
│   ├── __init__.py
│   ├── test_evaluator.py
│   ├── test_fetcher_and_cli.py
│   └── test_reporting.py
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── pyproject.toml
├── README.md
└── requirements.txt
```

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
