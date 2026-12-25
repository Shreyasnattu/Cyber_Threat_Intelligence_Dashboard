"""Tests run fully offline in demo mode (no API keys required)."""

import pytest

from cti.config import Settings
from cti.indicators import IndicatorType, detect_indicator
from cti.scoring import assess
from cti.clients import SourceResult
from cti.service import ThreatIntelService


@pytest.mark.parametrize(
    "value,expected",
    [
        ("8.8.8.8", IndicatorType.IP),
        ("2001:4860:4860::8888", IndicatorType.IP),
        ("https://example.com/path", IndicatorType.URL),
        ("Example.COM", IndicatorType.DOMAIN),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         IndicatorType.FILE_HASH),
        ("d41d8cd98f00b204e9800998ecf8427e", IndicatorType.FILE_HASH),
    ],
)
def test_detect_indicator(value, expected):
    kind, _ = detect_indicator(value)
    assert kind is expected


def test_detect_indicator_rejects_garbage():
    with pytest.raises(ValueError):
        detect_indicator("not an indicator!!")


def test_demo_analysis_produces_report():
    service = ThreatIntelService(Settings(None, None, None))
    report = service.analyse("8.8.8.8")
    assert report["indicator_type"] == "ip"
    assert report["demo_mode"] is True
    assert 0 <= report["risk"]["score"] <= 100
    assert len(report["sources"]) == 3


def test_scoring_weights_and_verdict():
    results = [
        SourceResult("VirusTotal", True, malicious_votes=40, total_votes=80),
        SourceResult("AbuseIPDB", True, abuse_confidence=90),
        SourceResult("AlienVault OTX", True, pulse_count=6),
    ]
    risk = assess(results)
    assert risk.score >= 80
    assert risk.verdict == "Critical"


def test_scoring_renormalises_missing_sources():
    results = [
        SourceResult("VirusTotal", True, malicious_votes=0, total_votes=80),
        SourceResult("AbuseIPDB", False, error="IP only"),
    ]
    assert assess(results).score == 0
