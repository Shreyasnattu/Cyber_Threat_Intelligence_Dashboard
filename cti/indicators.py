"""Indicator-of-compromise (IOC) type detection and validation."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from enum import Enum
from urllib.parse import urlparse


class IndicatorType(str, Enum):
    IP = "ip"
    URL = "url"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"


_HASH_LENGTHS = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$"
)


def detect_indicator(value: str) -> tuple[IndicatorType, str]:
    """Classify a user-supplied indicator.

    Returns ``(type, normalised_value)``. Raises ``ValueError`` for input
    that is not a recognisable IP, URL, domain or file hash.
    """
    value = value.strip()
    if not value:
        raise ValueError("Indicator must not be empty.")

    # File hash (MD5 / SHA-1 / SHA-256, hex only)
    if re.fullmatch(r"[a-fA-F0-9]+", value) and len(value) in _HASH_LENGTHS:
        return IndicatorType.FILE_HASH, value.lower()

    # IP address (v4 or v6)
    try:
        return IndicatorType.IP, str(ipaddress.ip_address(value))
    except ValueError:
        pass

    # URL
    parsed = urlparse(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return IndicatorType.URL, value

    # Bare domain
    if _DOMAIN_RE.match(value):
        return IndicatorType.DOMAIN, value.lower()

    raise ValueError(
        "Could not recognise the indicator. Enter an IP address, "
        "a URL, a domain, or an MD5/SHA-1/SHA-256 file hash."
    )


def hash_algorithm(value: str) -> str:
    """Return the hash algorithm name for a hex digest."""
    return _HASH_LENGTHS.get(len(value), "unknown")


def url_identifier(url: str) -> str:
    """VirusTotal v3 URL identifier: unpadded base64url of the URL."""
    import base64

    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def sha256_of(data: bytes) -> str:
    """Convenience helper used by tests and report generation."""
    return hashlib.sha256(data).hexdigest()
