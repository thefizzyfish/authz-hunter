"""Scope-checking helpers: decide whether a host/URL is in scope."""

from __future__ import annotations

from urllib.parse import urlparse


def _normalize_host(host: str) -> str:
    return host.lower().rstrip(".")


def _host_matches(host: str, pattern: str) -> bool:
    """Check if *host* matches a single allow/deny pattern."""
    host = _normalize_host(host)
    pattern = _normalize_host(pattern)

    if pattern.startswith("*."):
        suffix = pattern[1:]  # e.g. ".example.com"
        return host.endswith(suffix) and host != suffix.lstrip(".")
    return host == pattern


def is_in_scope(host: str, allow: list[str], deny: list[str]) -> bool:
    """Return True if *host* is allowed and not denied.

    - Deny overrides allow.
    - Empty allow list means nothing is in scope.
    """
    if not allow:
        return False
    host = _normalize_host(host)
    if any(_host_matches(host, d) for d in deny):
        return False
    return any(_host_matches(host, a) for a in allow)


def is_url_in_scope(url: str, allow: list[str], deny: list[str]) -> bool:
    """Extract host from *url* and delegate to :func:`is_in_scope`."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return is_in_scope(host, allow, deny)
