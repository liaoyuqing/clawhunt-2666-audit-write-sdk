"""Salted digest of the client IP address."""

from __future__ import annotations

import hashlib
import ipaddress

DIGEST_ALGORITHM = "sha256+salt:v1"


def normalize_client_ip(raw: str | None) -> str | None:
    """Return a canonical textual form of an IP address, or None when unparsable.

    Accepts the shapes a reverse proxy or an ASGI server may hand over:
    bare address, address with port, and IPv6 wrapped in square brackets.
    """
    if raw is None:
        return None
    candidate = raw.strip()
    if not candidate:
        return None
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        return None


def ip_digest(raw_ip: str | None, salt: str) -> str | None:
    """Return the lower-case hex SHA-256 of ``salt:normalized_ip``.

    Returns None when the input is absent or unparsable; the caller stores a
    null digest plus an explicitness flag rather than any readable value.
    """
    normalized = normalize_client_ip(raw_ip)
    if normalized is None:
        return None
    payload = f"{salt}:{normalized}".encode()
    return hashlib.sha256(payload).hexdigest()

