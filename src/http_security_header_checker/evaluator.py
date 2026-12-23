"""Security header evaluation, scoring, grading, and information-disclosure checks."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Mapping
from urllib.parse import urlparse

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


def normalize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a lowercase-keyed header dictionary with stripped values."""
    normalized: dict[str, str] = {}
    for key, value in headers.items():
        lower_key = key.strip().lower()
        clean_val = value.strip()
        if lower_key in normalized and clean_val:
            normalized[lower_key] = f"{normalized[lower_key]}, {clean_val}"
        else:
            normalized[lower_key] = clean_val
    return normalized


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


def _parse_csp_directives(csp_value: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy header into directive -> token list."""
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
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


def _evaluate_hsts(headers: Mapping[str, str], target_url: str) -> HeaderFinding:
    name = "Strict-Transport-Security"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())
    scheme = urlparse(target_url).scheme.lower()
    http_note = (
        " Note: Target was accessed over plain HTTP; browsers ignore HSTS unless served over HTTPS."
        if scheme == "http"
        else ""
    )

    if not value:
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

    directives = [part.strip() for part in value.split(";") if part.strip()]
    directive_names = {d.split("=", 1)[0].strip().lower() for d in directives}
    max_age_match = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?', value, re.IGNORECASE)
    max_age = int(max_age_match.group(1)) if max_age_match else None
    has_subdomains = "includesubdomains" in directive_names
    has_preload = "preload" in directive_names

    if max_age is None:
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.5,
            message=f"Missing valid numeric max-age directive.{http_note}",
            remediation=(
                "Include a valid max-age of at least 31536000 seconds "
                "(e.g., 'max-age=31536000; includeSubDomains; preload')."
            ),
        )

    if max_age < HSTS_MIN_MAX_AGE:
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.5,
            message=(
                f"max-age={max_age} is below the recommended minimum of "
                f"{HSTS_MIN_MAX_AGE} seconds (1 year).{http_note}"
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
            value=value,
            weight=weight,
            points=weight * 0.75,
            message=(
                f"Strong max-age={max_age}, but 'includeSubDomains' is missing.{http_note}"
            ),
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
        value=value,
        weight=weight,
        points=float(weight),
        message=f"Configured with max-age={max_age} {preload_status}{http_note}",
        remediation=remediation,
    )


def _evaluate_csp(headers: Mapping[str, str]) -> HeaderFinding:
    name = "Content-Security-Policy"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

    if value is None:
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

    directives = _parse_csp_directives(value)
    if not directives:
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.25,
            message="Header is present but contains no valid directives.",
            remediation="Specify explicit CSP directives such as default-src 'self' and script-src 'self'.",
        )

    weak_findings: list[str] = []
    for directive, tokens in directives.items():
        lower_tokens = [tok.lower().strip("'\"") for tok in tokens]
        raw_tokens = [tok.lower() for tok in tokens]
        if "unsafe-inline" in lower_tokens:
            weak_findings.append(f"{directive} uses 'unsafe-inline'")
        if "unsafe-eval" in lower_tokens:
            weak_findings.append(f"{directive} uses 'unsafe-eval'")
        if "*" in raw_tokens:
            weak_findings.append(f"{directive} uses wildcard '*'")

    if weak_findings:
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.5,
            message=f"Weak CSP directive(s) detected: {'; '.join(weak_findings)}.",
            remediation=(
                "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources; "
                "use nonces, SHA hashes, and explicit trusted origins instead."
            ),
        )

    return HeaderFinding(
        header=name,
        status="pass",
        value=value,
        weight=weight,
        points=float(weight),
        message="Content-Security-Policy is present without obvious weak directives.",
        remediation="No action required.",
    )


def _evaluate_x_content_type_options(headers: Mapping[str, str]) -> HeaderFinding:
    name = "X-Content-Type-Options"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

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


def _evaluate_x_frame_options(headers: Mapping[str, str]) -> HeaderFinding:
    name = "X-Frame-Options"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())
    csp_value = headers.get("content-security-policy", "")
    csp_directives = _parse_csp_directives(csp_value) if csp_value else {}
    frame_ancestors = csp_directives.get("frame-ancestors")

    if value is not None:
        upper_val = value.strip().upper()
        if upper_val in {"DENY", "SAMEORIGIN"}:
            extra = (
                " Also reinforced by CSP frame-ancestors."
                if frame_ancestors is not None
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

    if frame_ancestors is not None:
        if "*" in [tok.strip() for tok in frame_ancestors] or not frame_ancestors:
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
                f"({' '.join(frame_ancestors)})."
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


def _evaluate_referrer_policy(headers: Mapping[str, str]) -> HeaderFinding:
    name = "Referrer-Policy"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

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


def _evaluate_permissions_policy(headers: Mapping[str, str]) -> HeaderFinding:
    name = "Permissions-Policy"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

    if value is None:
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

    if not value.strip():
        return HeaderFinding(
            header=name,
            status="warn",
            value=value,
            weight=weight,
            points=weight * 0.25,
            message="Header is present but empty.",
            remediation="Specify explicit browser feature restrictions such as 'camera=(), geolocation=()'.",
        )

    return HeaderFinding(
        header=name,
        status="pass",
        value=value,
        weight=weight,
        points=float(weight),
        message="Permissions-Policy is present.",
        remediation="No action required.",
    )


def _evaluate_coop(headers: Mapping[str, str]) -> HeaderFinding:
    name = "Cross-Origin-Opener-Policy"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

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


def _evaluate_corp(headers: Mapping[str, str]) -> HeaderFinding:
    name = "Cross-Origin-Resource-Policy"
    weight = HEADER_WEIGHTS[name]
    value = headers.get(name.lower())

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


def evaluate_info_disclosure(headers: Mapping[str, str]) -> list[InfoDisclosureFinding]:
    """Identify response headers that disclose server or framework metadata."""
    normalized = normalize_headers(headers)
    findings: list[InfoDisclosureFinding] = []
    for canonical in INFO_DISCLOSURE_HEADERS:
        val = normalized.get(canonical.lower())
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
    headers: Mapping[str, str],
    *,
    url: str,
    final_url: str | None = None,
    status_code: int | None = None,
    method: str = "GET",
    redirect_chain: list[str] | None = None,
) -> TargetReport:
    """Evaluate all security and information-disclosure headers for a response."""
    effective_url = final_url or url
    normalized = normalize_headers(headers)

    findings = [
        _evaluate_hsts(normalized, effective_url),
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
