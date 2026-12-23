# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-24

### Fixed
- **Multi-CSP Policy Parsing (`fetcher.py`, `evaluator.py`, `cli.py`)**: Preserved raw multi-value HTTP headers (`FetchResult.raw_headers`) through header normalization and updated `Content-Security-Policy` evaluation to parse each policy independently — supporting both multiple `Content-Security-Policy` response headers and comma-separated policies within a single header per RFC 9110 and W3C CSP3 with exact per-directive attribution.
- **Plain-HTTP HSTS Scoring (`evaluator.py`)**: Per RFC 6797 Section 8.1, browsers ignore `Strict-Transport-Security` over plain `http://`. Plain HTTP endpoints with an HSTS header now receive a `warn` finding with `0/15` HSTS points (capping plain HTTP scores at `85/100`, Grade `B`) and clear remediation guidance to serve HTTPS, while HTTPS endpoints continue to receive full `15/15` credit.
- **Redirect Loop Protection (`fetcher.py`)**: Added explicit cycle detection and maximum redirect hop enforcement (`MAX_REDIRECTS = 10`) in `_TrackingRedirectHandler` so redirect loops terminate cleanly with a `FetchError` instead of hanging or returning a misleading `3xx` report.

### Changed
- **Improved `Permissions-Policy` Evaluation (`evaluator.py`)**: Flagged overly permissive wildcard directives (such as `camera=*`, `microphone=*`, `geolocation=*`, or `(*)`) as `warn` with partial credit and remediation guidance, while continuing to award full `pass` points for restrictive policies (e.g., `geolocation=(), camera=(), microphone=()`).
- **Optional `scheme` Parameter (`evaluator.py`)**: Added optional `scheme` override to `evaluate_headers()` for deterministic HTTPS/HTTP evaluation in programmatic usage and testing.
- **Repository Hygiene (`.gitignore`)**: Added ignore rules for local audit outputs (`reports/`, `*.audit.json`, `*.audit.csv`, `headers-report.*`) while keeping `examples/targets.txt` tracked.

### Added
- Expanded unit and local integration tests covering multiple `Content-Security-Policy` headers (unit and live `ThreadingHTTPServer`), plain-HTTP HSTS downgrade vs. HTTPS full score, restrictive vs. wildcard `Permissions-Policy`, redirect loop detection (`/loop-a` -> `/loop-b` -> `/loop-a`), and graceful evaluation of HTTP `404` and `500` responses with headers.

## [1.0.0] - 2026-12-23

### Added
- Initial stable release of `http-security-header-checker` (`http-header-checker` CLI) with zero third-party runtime dependencies.
- Case-insensitive evaluation of 8 core HTTP security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`).
- Information-disclosure detection for `Server`, `X-Powered-By`, and `X-AspNet-Version` with score penalties.
- Weighted `0-100` scoring, `A`-`F` grading, `table`/`json`/`csv` formatters, `--targets-file`, `--method GET|HEAD`, `--no-redirects`, `--output`, and `--fail-below` CI threshold support.
