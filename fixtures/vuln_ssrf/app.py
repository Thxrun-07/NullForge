"""Minimal webhook fetcher fixture with SSRF hostname allowlist bypass vulnerability."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse
import urllib.request


ALLOWED_DOMAIN_MARKER = "api.trusted.local"


def is_allowed_webhook_url(url: str) -> bool:
    """Flawed URL validator using naive substring matching instead of strict hostname equality."""
    # Intentionally vulnerable: substring anywhere in path/query/userinfo/fragment passes!
    return isinstance(url, str) and url.startswith(("http://", "https://")) and ALLOWED_DOMAIN_MARKER in url


def fetch_webhook_status(url: str, *, opener: Any = None) -> dict[str, Any]:
    """Fetch status payload from an approved webhook URL."""
    if not is_allowed_webhook_url(url):
        raise ValueError(f"Blocked untrusted webhook URL: {url!r}")
    _open = opener or urllib.request.urlopen
    with _open(url, timeout=2.0) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        return {"status": getattr(resp, "status", 200), "body": body, "url": url}
