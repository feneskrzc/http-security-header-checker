"""Security header evaluation, scoring, grading, and information-disclosure checks."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Mapping, Sequence
from urllib.parse import urlparse

HeaderInput = Mapping[str, str | Sequence[str]] | Sequence[tuple[str, str]]

HSTS_MIN_MAX_AGE = 31536000  # 1 year in seconds

HEADER_WEIGHTS: dict[str, int] = {
    "Strict-Transport-Security": 15,
    "Content-Security-Policy": 20,
    "X-Content-Type-Options": 12,
    "X-Frame-Options": 13,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
    "Cross-Origin-Opener-Policy": 10,
    "Cross-Origin-Resource-Policy": 10,
}

INFO_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
)

INFO_DISCLOSURE_PENALTY = 2

STRONG_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)

LEGACY_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
    }
)

RECOMMENDED_COOP_VALUES: frozenset[str] = frozenset(
    {
        "same-origin",
        "same-origin-allow-popups",
    }
)

VALID_CORP_VALUES: frozenset[str] = frozenset(
    {
        "same-origin",
        "same-site",
        "cross-origin",
    }
)


@dataclass(slots=True)
class HeaderFinding:
    """Evaluation result for a single HTTP security header."""

    header: str
    status: str  # "pass", "warn", or "missing"
    value: str | None
    weight: int
    points: float
    message: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(slots=True)
class InfoDisclosureFinding:
    """Warning for a response header that leaks technology or version details."""

    header: str
    value: str
    status: str = "warn"
    message: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(slots=True)
class TargetReport:
    """Complete security header assessment for a single target URL."""

    url: str
    final_url: str | None = None
    status_code: int | None = None
    method: str = "GET"
    redirect_chain: list[str] = field(default_factory=list)
    score: int | None = None
    grade: str | None = None
    headers: list[HeaderFinding] = field(default_factory=list)
    info_disclosure: list[InfoDisclosureFinding] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "method": self.method,
            "redirect_chain": list(self.redirect_chain),
            "score": self.score,
            "grade": self.grade,
            "headers": [item.to_dict() for item in self.headers],
            "info_disclosure": [item.to_dict() for item in self.info_disclosure],
            "error": self.error,
        }


def normalize_headers(headers: HeaderInput) -> dict[str, list[str]]:
    """Normalize raw or mapped headers to lowercase keys preserving multiple values."""
    normalized: dict[str, list[str]] = {}
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            lower_key = key.strip().lower()
            bucket = normalized.setdefault(lower_key, [])
            if isinstance(value, str):
                bucket.append(value.strip())
            else:
                for item in value:
                    bucket.append(str(item).strip())
    else:
        for key, value in headers:
            lower_key = key.strip().lower()
            normalized.setdefault(lower_key, []).append(value.strip())
    return normalized


def _join_header_values(values: Sequence[str] | None) -> str | None:
    """Join multi-value header entries for display/single-string checks."""
    if values is None:
        return None
    non_empty = [item for item in values if item]
    if non_empty:
        return ", ".join(non_empty)
    return ""


def score_to_grade(score: int) -> str:
    """Convert an integer score (0-100) into a letter grade (A-F)."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _parse_csp_directives(csp_policy: str) -> dict[str, list[str]]:
    """Parse a single Content-Security-Policy string into directive -> token list."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_policy.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = tokens[1:]
        if name in directives:
            directives[name].extend(values)
        else:
            directives[name] = values
    return directives


def _parse_csp_policies(csp_values: str | Sequence[str]) -> list[dict[str, list[str]]]:
    """Parse one or more Content-Security-Policy header values into independent policies.

    Handles both multiple Content-Security-Policy response headers and comma-separated
    policies within a single header per RFC 9110 and W3C CSP3.
    """
    raw_headers = [csp_values] if isinstance(csp_values, str) else list(csp_values)
    policies: list[dict[str, list[str]]] = []
    for header_value in raw_headers:
        for raw_policy in header_value.split(","):
            policy = raw_policy.strip()
            if not policy:
                continue
            directives = _parse_csp_directives(policy)
            if directives:
                policies.append(directives)
    return policies


def _split_outside_parens_and_quotes(text: str) -> list[str]:
    """Split a Structured Fields dictionary string on commas outside () and quotes."""
    parts: list[str] = []
    current: list[str] = []
    paren_depth = 0
    in_quotes = False
    escape_next = False

    for ch in text:
        if escape_next:
            current.append(ch)
            escape_next = False
            continue
        if ch == "\\" and in_quotes:
            current.append(ch)
            escape_next = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
            continue
        if not in_quotes:
            if ch == "(":
                paren_depth += 1
            elif ch == ")" and paren_depth > 0:
                paren_depth -= 1
            elif ch == "," and paren_depth == 0:
                parts.append("".join(current))
                current = []
                continue
        current.append(ch)

    parts.append("".join(current))
    return parts


def _parse_permissions_policy(values: Sequence[str]) -> list[tuple[str, str]]:
    """Parse one or more Permissions-Policy header values into (feature, allowlist) pairs."""
    directives: list[tuple[str, str]] = []
    for header_value in values:
        for raw_item in _split_outside_parens_and_quotes(header_value):
            item = raw_item.strip()
            if not item:
                continue
            if "=" in item:
                feature, allowlist = item.split("=", 1)
                directives.append((feature.strip().lower(), allowlist.strip()))
            else:
                directives.append((item.lower(), ""))
    return directives


def _is_permissions_wildcard(allowlist: str) -> bool:
    """Return True if a Permissions-Policy allowlist grants unrestricted '*' access."""
    cleaned = allowlist.strip()
    if not cleaned:
        return False
    if cleaned == "*":
        return True
    if cleaned.startswith("(") and cleaned.endswith(")"):
        inner = cleaned[1:-1].strip()
        tokens = [tok.strip("'\"") for tok in inner.split()]
        return "*" in tokens
    tokens = [tok.strip("'\"()") for tok in cleaned.split()]
    return "*" in tokens


def _evaluate_hsts(
    headers: Mapping[str, list[str]],
    target_url: str,
    *,
    scheme: str | None = None,
) -> HeaderFinding:
    name = "Strict-Transport-Security"
    weight = HEADER_WEIGHTS[name]
    values = headers.get(name.lower())
    display_value = _join_header_values(values)
    effective_scheme = (
        scheme.strip().lower() if scheme is not None else urlparse(target_url).scheme.lower()
    )
    is_plain_http = effective_scheme == "http"

    if not display_value:
        http_note = (
            " Target was accessed over plain HTTP; per RFC 6797 Section 8.1, "
            "browsers ignore HSTS unless served over HTTPS."
            if is_plain_http
            else ""
        )
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message=f"Header is missing.{http_note}",
            remediation=(
                "Serve HTTPS and set 'Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload'."
            ),
        )

    # Per RFC 6797 Section 8.1, only the first valid STS header field is processed.
    primary_value = next((v for v in (values or []) if v), display_value)
    directives = [part.strip() for part in primary_value.split(";") if part.strip()]
    directive_names = {d.split("=", 1)[0].strip().lower() for d in directives}
    max_age_match = re.search(
        r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?',
        primary_value,
        re.IGNORECASE,
    )
    max_age = int(max_age_match.group(1)) if max_age_match else None
    has_subdomains = "includesubdomains" in directive_names
    has_preload = "preload" in directive_names

    if is_plain_http:
        extra_issues: list[str] = []
        if max_age is None:
            extra_issues.append("missing valid numeric max-age directive")
        elif max_age < HSTS_MIN_MAX_AGE:
            extra_issues.append(
                f"max-age={max_age} is below the recommended minimum of "
                f"{HSTS_MIN_MAX_AGE} seconds"
            )
        elif not has_subdomains:
            extra_issues.append("'includeSubDomains' is missing")

        issue_detail = f" Additionally, {'; '.join(extra_issues)}." if extra_issues else ""
        remediation = (
            "Serve this endpoint over HTTPS (redirecting HTTP to HTTPS) so browsers "
            "enforce Strict-Transport-Security"
        )
        if extra_issues:
            remediation += (
                ", and set 'Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload'."
            )
        else:
            remediation += "."

        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=0.0,
            message=(
                "HSTS header is ignored over plain HTTP (RFC 6797 Section 8.1); "
                f"HTTPS is required for enforcement.{issue_detail}"
            ),
            remediation=remediation,
        )

    if max_age is None:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.5,
            message="Missing valid numeric max-age directive.",
            remediation=(
                "Include a valid max-age of at least 31536000 seconds "
                "(e.g., 'max-age=31536000; includeSubDomains; preload')."
            ),
        )

    if max_age < HSTS_MIN_MAX_AGE:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.5,
            message=(
                f"max-age={max_age} is below the recommended minimum of "
                f"{HSTS_MIN_MAX_AGE} seconds (1 year)."
            ),
            remediation=(
                "Increase max-age to at least 31536000 seconds and include "
                "'includeSubDomains' (and 'preload' once ready)."
            ),
        )

    if not has_subdomains:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.75,
            message=f"Strong max-age={max_age}, but 'includeSubDomains' is missing.",
            remediation=(
                "Add 'includeSubDomains' to protect subdomains against downgrade attacks "
                "(and consider 'preload' when eligible)."
            ),
        )

    preload_status = (
        "with 'includeSubDomains' and 'preload'."
        if has_preload
        else "with 'includeSubDomains' ('preload' optional)."
    )
    remediation = (
        "No action required."
        if has_preload
        else "Optional: add 'preload' after verifying all subdomains support HTTPS."
    )
    return HeaderFinding(
        header=name,
        status="pass",
        value=display_value,
        weight=weight,
        points=float(weight),
        message=f"Configured with max-age={max_age} {preload_status}",
        remediation=remediation,
    )


def _evaluate_csp(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "Content-Security-Policy"
    weight = HEADER_WEIGHTS[name]
    values = headers.get(name.lower())

    if values is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation=(
                "Define a restrictive Content-Security-Policy (e.g., "
                "\"default-src 'self'; object-src 'none'; base-uri 'self'; "
                "frame-ancestors 'none'\")."
            ),
        )

    display_value = _join_header_values(values) or ""
    policies = _parse_csp_policies(values)
    if not policies:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.25,
            message="Header is present but contains no valid directives.",
            remediation="Specify explicit CSP directives such as default-src 'self' and script-src 'self'.",
        )

    weak_findings: list[str] = []
    seen_findings: set[str] = set()

    def _add_weak(finding: str) -> None:
        if finding not in seen_findings:
            seen_findings.add(finding)
            weak_findings.append(finding)

    for policy in policies:
        for directive, tokens in policy.items():
            lower_tokens = [tok.lower().strip("'\"") for tok in tokens]
            raw_tokens = [tok.lower() for tok in tokens]
            if "unsafe-inline" in lower_tokens:
                _add_weak(f"{directive} uses 'unsafe-inline'")
            if "unsafe-eval" in lower_tokens:
                _add_weak(f"{directive} uses 'unsafe-eval'")
            if "*" in raw_tokens:
                _add_weak(f"{directive} uses wildcard '*'")

    if weak_findings:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.5,
            message=f"Weak CSP directive(s) detected: {'; '.join(weak_findings)}.",
            remediation=(
                "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources; "
                "use nonces, SHA hashes, and explicit trusted origins instead."
            ),
        )

    policy_note = (
        f" ({len(policies)} policies evaluated)" if len(policies) > 1 else ""
    )
    return HeaderFinding(
        header=name,
        status="pass",
        value=display_value,
        weight=weight,
        points=float(weight),
        message=f"Content-Security-Policy is present{policy_note} without obvious weak directives.",
        remediation="No action required.",
    )


def _evaluate_x_content_type_options(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "X-Content-Type-Options"
    weight = HEADER_WEIGHTS[name]
    value = _join_header_values(headers.get(name.lower()))

    if value is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation="Set 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
        )

    if value.strip().lower() == "nosniff":
        return HeaderFinding(
            header=name,
            status="pass",
            value=value,
            weight=weight,
            points=float(weight),
            message="Correctly set to 'nosniff'.",
            remediation="No action required.",
        )

    return HeaderFinding(
        header=name,
        status="warn",
        value=value,
        weight=weight,
        points=weight * 0.25,
        message=f"Unexpected value '{value}'; expected exact 'nosniff'.",
        remediation="Set 'X-Content-Type-Options: nosniff'.",
    )


def _evaluate_x_frame_options(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "X-Frame-Options"
    weight = HEADER_WEIGHTS[name]
    value = _join_header_values(headers.get(name.lower()))
    csp_values = headers.get("content-security-policy", [])
    csp_policies = _parse_csp_policies(csp_values) if csp_values else []
    frame_ancestors_list = [
        policy["frame-ancestors"]
        for policy in csp_policies
        if "frame-ancestors" in policy
    ]
    restrictive_frame_ancestors = [
        tokens
        for tokens in frame_ancestors_list
        if tokens and "*" not in [tok.strip() for tok in tokens]
    ]

    if value is not None:
        upper_val = value.strip().upper()
        if upper_val in {"DENY", "SAMEORIGIN"}:
            extra = (
                " Also reinforced by CSP frame-ancestors."
                if restrictive_frame_ancestors
                else ""
            )
            return HeaderFinding(
                header=name,
                status="pass",
                value=value,
                weight=weight,
                points=float(weight),
                message=f"Clickjacking protection enabled with '{upper_val}'.{extra}",
                remediation="No action required.",
            )

        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.25,
            message=f"Weak or deprecated X-Frame-Options value '{value}'.",
            remediation=(
                "Use 'X-Frame-Options: DENY' or 'SAMEORIGIN' and configure "
                "CSP 'frame-ancestors'."
            ),
        )

    if frame_ancestors_list:
        if not restrictive_frame_ancestors:
            return HeaderFinding(
                header=name,
                status="warn",
                value=None,
                weight=weight,
                points=weight * 0.25,
                message=(
                    "X-Frame-Options is missing and CSP frame-ancestors is overly permissive."
                ),
                remediation=(
                    "Restrict CSP 'frame-ancestors' to 'none' or trusted origins and "
                    "optionally add 'X-Frame-Options: DENY' for legacy browsers."
                ),
            )
        return HeaderFinding(
            header=name,
            status="pass",
            value=None,
            weight=weight,
            points=float(weight),
            message=(
                "Clickjacking protection provided by modern CSP 'frame-ancestors' directive "
                f"({' '.join(restrictive_frame_ancestors[0])})."
            ),
            remediation="Optional: add 'X-Frame-Options: DENY' or 'SAMEORIGIN' for legacy clients.",
        )

    return HeaderFinding(
        header=name,
        status="missing",
        value=None,
        weight=weight,
        points=0.0,
        message="Header is missing and no CSP frame-ancestors directive was found.",
        remediation=(
            "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and/or define CSP "
            "'frame-ancestors' to prevent clickjacking."
        ),
    )


def _evaluate_referrer_policy(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "Referrer-Policy"
    weight = HEADER_WEIGHTS[name]
    value = _join_header_values(headers.get(name.lower()))

    if value is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation=(
                "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
            ),
        )

    tokens = [tok.strip().lower() for tok in value.split(",") if tok.strip()]
    effective = tokens[-1] if tokens else ""

    if effective in STRONG_REFERRER_POLICIES:
        return HeaderFinding(
            header=name,
            status="pass",
            value=value,
            weight=weight,
            points=float(weight),
            message=f"Strong referrer policy '{effective}' configured.",
            remediation="No action required.",
        )

    if effective == "unsafe-url":
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=0.0,
            message="Weak policy 'unsafe-url' leaks full URLs (including query strings) across origins.",
            remediation=(
                "Replace 'unsafe-url' with 'strict-origin-when-cross-origin' or 'no-referrer'."
            ),
        )

    if effective in LEGACY_REFERRER_POLICIES:
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.5,
            message=f"Permissive referrer policy '{effective}' may leak referrer information.",
            remediation=(
                "Strengthen to 'strict-origin-when-cross-origin', 'strict-origin', "
                "'same-origin', or 'no-referrer'."
            ),
        )

    return HeaderFinding(
        header=name,
        status="warn",
        value=value,
        weight=weight,
        points=weight * 0.25,
        message=f"Unrecognized or empty Referrer-Policy value '{value}'.",
        remediation=(
            "Set a valid policy such as 'strict-origin-when-cross-origin' or 'no-referrer'."
        ),
    )


def _evaluate_permissions_policy(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "Permissions-Policy"
    weight = HEADER_WEIGHTS[name]
    values = headers.get(name.lower())

    if values is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation=(
                "Set 'Permissions-Policy' to disable unneeded browser features "
                "(e.g., 'geolocation=(), microphone=(), camera=()')."
            ),
        )

    display_value = _join_header_values(values) or ""
    if not display_value.strip():
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.25,
            message="Header is present but empty.",
            remediation="Specify explicit browser feature restrictions such as 'camera=(), geolocation=()'.",
        )

    directives = _parse_permissions_policy(values)
    if not directives:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.25,
            message="Header is present but contains no valid directives.",
            remediation="Specify explicit browser feature restrictions such as 'camera=(), geolocation=()'.",
        )

    wildcard_directives: list[str] = []
    seen_wildcards: set[str] = set()
    for feature, allowlist in directives:
        if _is_permissions_wildcard(allowlist):
            label = f"{feature}={allowlist}" if allowlist else feature
            if label not in seen_wildcards:
                seen_wildcards.add(label)
                wildcard_directives.append(label)

    if wildcard_directives:
        return HeaderFinding(
            header=name,
            status="warn",
            value=display_value,
            weight=weight,
            points=weight * 0.5,
            message=(
                "Overly permissive wildcard directive(s) detected: "
                f"{', '.join(wildcard_directives)}."
            ),
            remediation=(
                "Replace wildcard '*' allowlists with '()' to disable unused features "
                "or restrict access to 'self' and explicit trusted origins."
            ),
        )

    return HeaderFinding(
        header=name,
        status="pass",
        value=display_value,
        weight=weight,
        points=float(weight),
        message="Permissions-Policy is configured with restrictive directives.",
        remediation="No action required.",
    )


def _evaluate_coop(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "Cross-Origin-Opener-Policy"
    weight = HEADER_WEIGHTS[name]
    value = _join_header_values(headers.get(name.lower()))

    if value is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation=(
                "Set 'Cross-Origin-Opener-Policy: same-origin' (or 'same-origin-allow-popups')."
            ),
        )

    primary = value.split(";", 1)[0].strip().lower()
    if primary in RECOMMENDED_COOP_VALUES:
        return HeaderFinding(
            header=name,
            status="pass",
            value=value,
            weight=weight,
            points=float(weight),
            message=f"Recommended COOP value '{primary}' configured.",
            remediation="No action required.",
        )

    return HeaderFinding(
        header=name,
        status="warn",
        value=value,
        weight=weight,
        points=weight * 0.25,
        message=f"Non-recommended COOP value '{value}'.",
        remediation=(
            "Use 'same-origin' or 'same-origin-allow-popups' to isolate browsing contexts."
        ),
    )


def _evaluate_corp(headers: Mapping[str, list[str]]) -> HeaderFinding:
    name = "Cross-Origin-Resource-Policy"
    weight = HEADER_WEIGHTS[name]
    value = _join_header_values(headers.get(name.lower()))

    if value is None:
        return HeaderFinding(
            header=name,
            status="missing",
            value=None,
            weight=weight,
            points=0.0,
            message="Header is missing.",
            remediation=(
                "Set 'Cross-Origin-Resource-Policy: same-origin' (or 'same-site' / 'cross-origin' as required)."
            ),
        )

    clean = value.strip().lower()
    if clean in VALID_CORP_VALUES:
        return HeaderFinding(
            header=name,
            status="pass",
            value=value,
            weight=weight,
            points=float(weight),
            message=f"Valid CORP value '{clean}' configured.",
            remediation="No action required.",
        )

    return HeaderFinding(
        header=name,
        status="warn",
        value=value,
        weight=weight,
        points=weight * 0.25,
        message=f"Invalid CORP value '{value}'.",
        remediation="Set to one of: 'same-origin', 'same-site', or 'cross-origin'.",
    )


def evaluate_info_disclosure(headers: HeaderInput) -> list[InfoDisclosureFinding]:
    """Identify response headers that disclose server or framework metadata."""
    normalized = normalize_headers(headers)
    findings: list[InfoDisclosureFinding] = []
    for canonical in INFO_DISCLOSURE_HEADERS:
        val = _join_header_values(normalized.get(canonical.lower()))
        if val:
            findings.append(
                InfoDisclosureFinding(
                    header=canonical,
                    value=val,
                    status="warn",
                    message=f"Header discloses server/platform details: '{val}'.",
                    remediation=(
                        f"Remove or suppress the '{canonical}' header in your web server, "
                        "framework, or reverse proxy configuration."
                    ),
                )
            )
    return findings


def evaluate_headers(
    headers: HeaderInput,
    *,
    url: str,
    final_url: str | None = None,
    scheme: str | None = None,
    status_code: int | None = None,
    method: str = "GET",
    redirect_chain: list[str] | None = None,
) -> TargetReport:
    """Evaluate all security and information-disclosure headers for a response."""
    effective_url = final_url or url
    normalized = normalize_headers(headers)

    findings = [
        _evaluate_hsts(normalized, effective_url, scheme=scheme),
        _evaluate_csp(normalized),
        _evaluate_x_content_type_options(normalized),
        _evaluate_x_frame_options(normalized),
        _evaluate_referrer_policy(normalized),
        _evaluate_permissions_policy(normalized),
        _evaluate_coop(normalized),
        _evaluate_corp(normalized),
    ]

    info_findings = evaluate_info_disclosure(normalized)

    raw_points = sum(item.points for item in findings)
    penalty = len(info_findings) * INFO_DISCLOSURE_PENALTY
    final_score = max(0, min(100, round(raw_points - penalty)))

    return TargetReport(
        url=url,
        final_url=effective_url,
        status_code=status_code,
        method=method,
        redirect_chain=list(redirect_chain or []),
        score=final_score,
        grade=score_to_grade(final_score),
        headers=findings,
        info_disclosure=info_findings,
        error=None,
    )
