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
  1. `Strict-Transport-Security` (HSTS) — checks presence, `max-age >= 31536000`, `includeSubDomains`, `preload`, and notes when the target is accessed over plain `http://`.
  2. `Content-Security-Policy` (CSP) — checks presence and flags weak tokens (`'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`).
  3. `X-Content-Type-Options` — verifies exact `nosniff`.
  4. `X-Frame-Options` — validates `DENY` or `SAMEORIGIN`, and recognizes modern CSP `frame-ancestors` clickjacking protection.
  5. `Referrer-Policy` — validates strong policies (`no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`) and flags weak values such as `unsafe-url`.
  6. `Permissions-Policy` — verifies non-empty presence.
  7. `Cross-Origin-Opener-Policy` (COOP) — validates recommended isolation values (`same-origin`, `same-origin-allow-popups`).
  8. `Cross-Origin-Resource-Policy` (CORP) — validates `same-origin`, `same-site`, or `cross-origin`.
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

#### 1. Audit a local or authorized endpoint (Table output)

```bash
http-header-checker http://127.0.0.1:8080/secure
```

Sample output:

```text
========================================================================================
Target: http://127.0.0.1:8080/secure
HTTP 200 (GET) | Score: 100/100 | Grade: A

+------------------------------+--------+--------------------------------------+--------------------------------------------------------------------------------+
| Header                       | Status | Value                                | Assessment                                                                     |
+------------------------------+--------+--------------------------------------+--------------------------------------------------------------------------------+
| Strict-Transport-Security    | PASS   | max-age=63072000; includeSubDomai... | Configured with max-age=63072000 with 'includeSubDomains' and 'preload'. No... |
| Content-Security-Policy      | PASS   | default-src 'self'; script-src 's... | Content-Security-Policy is present without obvious weak directives.            |
| X-Content-Type-Options       | PASS   | nosniff                              | Correctly set to 'nosniff'.                                                    |
| X-Frame-Options              | PASS   | DENY                                 | Clickjacking protection enabled with 'DENY'. Also reinforced by CSP frame-a... |
| Referrer-Policy              | PASS   | strict-origin-when-cross-origin      | Strong referrer policy 'strict-origin-when-cross-origin' configured.           |
| Permissions-Policy           | PASS   | geolocation=(), camera=(), microp... | Permissions-Policy is present.                                                 |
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
| Strict-Transport-Security    | MISSING | <missing> | Header is missing. Note: Target was accessed over plain HTTP; browsers igno... |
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
http-header-checker --targets-file examples/targets.txt --format json --output report.json --fail-below 80
```

#### 4. Inspect redirect responses without following redirects using `HEAD`

```bash
http-header-checker https://example.com --method HEAD --no-redirects --format csv
```

## Scoring & Grading

Each of the 8 core security headers contributes weighted points summing to 100:

- `Content-Security-Policy`: 20
- `Strict-Transport-Security`: 15
- `X-Frame-Options` (or CSP `frame-ancestors`): 13
- `X-Content-Type-Options`: 12
- `Referrer-Policy`: 10
- `Permissions-Policy`: 10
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

## Running Tests

All automated tests run 100% locally against a synthetic `http.server.ThreadingHTTPServer` bound to `127.0.0.1` and never contact external hosts:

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
├── LICENSE
├── pyproject.toml
├── README.md
└── requirements.txt
```

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
