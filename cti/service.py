"""Orchestration: run all sources for one indicator and build a report."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from .clients import AbuseIPDBClient, OTXClient, VirusTotalClient
from .config import Settings
from .indicators import detect_indicator, hash_algorithm
from .scoring import assess


class ThreatIntelService:
    """Single entry point used by the web layer and the tests."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.from_env()
        timeout = self.settings.request_timeout
        self.clients = [
            VirusTotalClient(self.settings.virustotal_api_key, timeout),
            AbuseIPDBClient(self.settings.abuseipdb_api_key, timeout),
            OTXClient(self.settings.otx_api_key, timeout),
        ]

    def analyse(self, raw_indicator: str) -> dict[str, Any]:
        """Analyse one indicator and return a JSON-serialisable report."""
        kind, value = detect_indicator(raw_indicator)
        results = [client.lookup(kind, value) for client in self.clients]
        risk = assess(results)

        report: dict[str, Any] = {
            "indicator": value,
            "indicator_type": kind.value,
            "analysed_at": datetime.now(timezone.utc).isoformat(),
            "demo_mode": any(r.demo for r in results),
            "risk": asdict(risk),
            "sources": [asdict(r) for r in results],
        }
        if kind.value == "file_hash":
            report["hash_algorithm"] = hash_algorithm(value)
        return report
