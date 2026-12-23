"""HTTP header fetching and URL validation using the Python standard library."""

from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse

from . import __version__

DEFAULT_USER_AGENT = f"http-header-checker/{__version__}"
VALID_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
MAX_REDIRECTS = 10


class FetchError(Exception):
    """Raised when a target URL is invalid or cannot be fetched."""


@dataclass(slots=True)
class FetchResult:
    """Raw HTTP response metadata and headers for a checked URL."""

    url: str
    final_url: str
    status_code: int
    method: str
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)


class _TrackingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that records hops, enforces loop/hop limits, or disables redirects."""

    def __init__(self, *, follow_redirects: bool, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.redirect_chain: list[str] = []
        self._visited_urls: set[str] = set()

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not self.follow_redirects:
            return None

        self._visited_urls.add(req.full_url)
        resolved_url = urljoin(req.full_url, newurl)
        parsed = urlparse(resolved_url)
        if parsed.scheme.lower() not in {"http", "https"}:
            if hasattr(fp, "close"):
                fp.close()
            raise urllib.error.URLError(
                f"Blocked redirect to unsupported scheme: {parsed.scheme!r}"
            )

        if resolved_url in self._visited_urls:
            if hasattr(fp, "close"):
                fp.close()
            raise urllib.error.URLError(
                f"Redirect loop detected: {req.full_url} -> {resolved_url}"
            )

        if len(self.redirect_chain) >= self.max_redirects:
            if hasattr(fp, "close"):
                fp.close()
            raise urllib.error.URLError(
                f"Maximum redirect limit ({self.max_redirects}) exceeded."
            )

        self._visited_urls.add(resolved_url)
        self.redirect_chain.append(f"{code} {req.full_url} -> {resolved_url}")
        redirected = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if redirected is not None and req.get_method() == "HEAD":
            redirected.get_method = lambda: "HEAD"  # type: ignore[method-assign]
        return redirected


def validate_url(url: str) -> str:
    """Validate that a target string is an HTTP(S) URL with a non-empty host."""
    cleaned = url.strip()
    if not cleaned:
        raise FetchError("Target URL must not be empty.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise FetchError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}' in '{cleaned}'. "
            "Only http:// and https:// URLs are supported."
        )
    if not parsed.netloc or not parsed.hostname:
        raise FetchError(f"Invalid URL (missing hostname): '{cleaned}'.")

    return cleaned


def _extract_raw_headers(message: http.client.HTTPMessage) -> list[tuple[str, str]]:
    """Extract raw (name, value) header pairs preserving duplicate header lines."""
    return [(key.strip(), value.strip()) for key, value in message.items()]


def _merge_headers(raw_headers: list[tuple[str, str]]) -> dict[str, str]:
    """Convert raw header pairs into a case-preserving merged dictionary."""
    extracted: dict[str, str] = {}
    for clean_key, clean_val in raw_headers:
        lower_existing = next(
            (existing for existing in extracted if existing.lower() == clean_key.lower()),
            None,
        )
        if lower_existing is not None:
            if extracted[lower_existing] and clean_val:
                extracted[lower_existing] = f"{extracted[lower_existing]}, {clean_val}"
            elif clean_val:
                extracted[lower_existing] = clean_val
        else:
            extracted[clean_key] = clean_val
    return extracted


def _extract_headers(message: http.client.HTTPMessage) -> dict[str, str]:
    """Convert an HTTPMessage header container into a merged dict preserving values."""
    return _merge_headers(_extract_raw_headers(message))


def fetch_headers(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 10.0,
    follow_redirects: bool = True,
    user_agent: str = DEFAULT_USER_AGENT,
) -> FetchResult:
    """Fetch HTTP response headers from an authorized target URL."""
    validated_url = validate_url(url)

    normalized_method = method.strip().upper()
    if normalized_method not in VALID_METHODS:
        raise FetchError(f"Unsupported HTTP method '{method}'. Expected GET or HEAD.")

    if timeout <= 0:
        raise FetchError("Timeout must be greater than 0 seconds.")

    redirect_handler = _TrackingRedirectHandler(follow_redirects=follow_redirects)
    opener = urllib.request.build_opener(redirect_handler)

    request = urllib.request.Request(
        validated_url,
        method=normalized_method,
        headers={
            "User-Agent": user_agent,
            "Accept": "*/*",
        },
    )

    try:
        with opener.open(request, timeout=timeout) as response:
            raw_headers = _extract_raw_headers(response.headers)
            headers = _merge_headers(raw_headers)
            return FetchResult(
                url=validated_url,
                final_url=response.geturl(),
                status_code=int(response.status),
                method=normalized_method,
                headers=headers,
                raw_headers=raw_headers,
                redirect_chain=redirect_handler.redirect_chain,
            )
    except urllib.error.HTTPError as exc:
        try:
            raw_headers = _extract_raw_headers(exc.headers) if exc.headers else []
            headers = _merge_headers(raw_headers)
            final_url = exc.geturl() or validated_url
            return FetchResult(
                url=validated_url,
                final_url=final_url,
                status_code=int(exc.code),
                method=normalized_method,
                headers=headers,
                raw_headers=raw_headers,
                redirect_chain=redirect_handler.redirect_chain,
            )
        finally:
            exc.close()
    except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise FetchError(f"Failed to fetch '{validated_url}': {reason}") from exc
