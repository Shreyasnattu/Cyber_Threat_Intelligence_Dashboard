"""API clients for VirusTotal v3, AbuseIPDB v2 and AlienVault OTX.

Each client returns a normalised ``SourceResult`` so the scoring layer does
not care which vendor produced the data. When no API key is configured the
client returns deterministic demo data, clearly flagged with ``demo=True``,
so the dashboard is fully explorable without keys.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import requests

from .indicators import IndicatorType, url_identifier


@dataclass
class SourceResult:
    """Normalised verdict from one intelligence source."""

    source: str
    available: bool
    demo: bool = False
    malicious_votes: int = 0
    total_votes: int = 0
    abuse_confidence: int | None = None  # AbuseIPDB 0-100
    pulse_count: int | None = None  # OTX pulses mentioning the indicator
    reputation: int | None = None
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    @property
    def malicious_ratio(self) -> float:
        if self.total_votes:
            return self.malicious_votes / self.total_votes
        return 0.0


def _demo_seed(indicator: str, source: str) -> int:
    """Stable pseudo-random seed so demo results are reproducible."""
    digest = hashlib.sha256(f"{source}:{indicator}".encode()).hexdigest()
    return int(digest[:8], 16)


class VirusTotalClient:
    """VirusTotal API v3 client (IP, domain, URL and file reports)."""

    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout

    def lookup(self, kind: IndicatorType, value: str) -> SourceResult:
        if not self.api_key:
            return self._demo(value)
        path = {
            IndicatorType.IP: f"/ip_addresses/{value}",
            IndicatorType.DOMAIN: f"/domains/{value}",
            IndicatorType.URL: f"/urls/{url_identifier(value)}",
            IndicatorType.FILE_HASH: f"/files/{value}",
        }[kind]
        try:
            resp = requests.get(
                self.BASE + path,
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            attrs = resp.json()["data"]["attributes"]
        except (requests.RequestException, KeyError, ValueError) as exc:
            return SourceResult("VirusTotal", available=False, error=str(exc))

        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = sum(stats.values())
        return SourceResult(
            source="VirusTotal",
            available=True,
            malicious_votes=malicious,
            total_votes=total,
            reputation=attrs.get("reputation"),
            details={
                "analysis_stats": stats,
                "categories": attrs.get("categories", {}),
                "tags": attrs.get("tags", []),
            },
        )

    def _demo(self, value: str) -> SourceResult:
        seed = _demo_seed(value, "virustotal")
        total = 70 + seed % 25
        malicious = seed % 18
        return SourceResult(
            source="VirusTotal",
            available=True,
            demo=True,
            malicious_votes=malicious,
            total_votes=total,
            reputation=-(malicious * 3),
            details={"note": "Demo data — set VIRUSTOTAL_API_KEY for live results."},
        )


class AbuseIPDBClient:
    """AbuseIPDB API v2 client (IP reputation only)."""

    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str | None, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout

    def lookup(self, kind: IndicatorType, value: str) -> SourceResult:
        if kind is not IndicatorType.IP:
            return SourceResult(
                "AbuseIPDB", available=False,
                error="AbuseIPDB only supports IP addresses.",
            )
        if not self.api_key:
            seed = _demo_seed(value, "abuseipdb")
            return SourceResult(
                source="AbuseIPDB",
                available=True,
                demo=True,
                abuse_confidence=seed % 101,
                details={"note": "Demo data — set ABUSEIPDB_API_KEY for live results."},
            )
        try:
            resp = requests.get(
                f"{self.BASE}/check",
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": value, "maxAgeInDays": 90},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()["data"]
        except (requests.RequestException, KeyError, ValueError) as exc:
            return SourceResult("AbuseIPDB", available=False, error=str(exc))

        return SourceResult(
            source="AbuseIPDB",
            available=True,
            abuse_confidence=data.get("abuseConfidenceScore"),
            details={
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "usage_type": data.get("usageType"),
                "total_reports": data.get("totalReports"),
                "last_reported_at": data.get("lastReportedAt"),
            },
        )


class OTXClient:
    """AlienVault Open Threat Exchange (OTX) API client."""

    BASE = "https://otx.alienvault.com/api/v1/indicators"
    _SECTION = {
        IndicatorType.IP: "IPv4",
        IndicatorType.DOMAIN: "domain",
        IndicatorType.URL: "url",
        IndicatorType.FILE_HASH: "file",
    }

    def __init__(self, api_key: str | None, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout

    def lookup(self, kind: IndicatorType, value: str) -> SourceResult:
        if not self.api_key:
            seed = _demo_seed(value, "otx")
            return SourceResult(
                source="AlienVault OTX",
                available=True,
                demo=True,
                pulse_count=seed % 12,
                details={"note": "Demo data — set OTX_API_KEY for live results."},
            )
        section = self._SECTION[kind]
        try:
            resp = requests.get(
                f"{self.BASE}/{section}/{value}/general",
                headers={"X-OTX-API-KEY": self.api_key},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except (requests.RequestException, ValueError) as exc:
            return SourceResult("AlienVault OTX", available=False, error=str(exc))

        pulse_info = data.get("pulse_info", {})
        return SourceResult(
            source="AlienVault OTX",
            available=True,
            pulse_count=pulse_info.get("count", 0),
            details={
                "pulse_names": [
                    p.get("name") for p in pulse_info.get("pulses", [])[:5]
                ],
                "country": data.get("country_name"),
                "asn": data.get("asn"),
            },
        )
