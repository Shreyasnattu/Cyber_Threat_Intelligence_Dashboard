"""Risk scoring: combine per-source verdicts into one 0-100 score.

Weighting rationale (documented for interview discussion):
- VirusTotal engine consensus is the strongest signal (50%).
- AbuseIPDB abuse-confidence is a direct, recent-abuse signal (30%).
- OTX pulse presence is corroborating community intelligence (20%).

Unavailable sources are excluded and the remaining weights renormalised,
so a missing key never silently lowers the score.
"""

from __future__ import annotations

from dataclasses import dataclass

from .clients import SourceResult

_WEIGHTS = {"VirusTotal": 0.5, "AbuseIPDB": 0.3, "AlienVault OTX": 0.2}


@dataclass
class RiskAssessment:
    score: int  # 0 (clean) .. 100 (highly malicious)
    verdict: str  # Clean / Low / Medium / High / Critical
    explanation: list[str]


def _source_score(result: SourceResult) -> float | None:
    """Map one source's verdict onto 0-100, or None if unusable."""
    if not result.available:
        return None
    if result.source == "VirusTotal":
        # Even a handful of malicious engines is significant; saturate fast.
        return min(100.0, result.malicious_ratio * 400)
    if result.source == "AbuseIPDB":
        return float(result.abuse_confidence or 0)
    if result.source == "AlienVault OTX":
        # 1 pulse ~ 40, 3 pulses ~ 75, 6+ pulses ~ 100.
        pulses = result.pulse_count or 0
        return min(100.0, pulses * 25) if pulses else 0.0
    return None


def assess(results: list[SourceResult]) -> RiskAssessment:
    """Combine source results into a weighted risk assessment."""
    weighted_sum = 0.0
    weight_total = 0.0
    explanation: list[str] = []

    for result in results:
        score = _source_score(result)
        if score is None:
            explanation.append(f"{result.source}: unavailable ({result.error}).")
            continue
        weight = _WEIGHTS.get(result.source, 0.0)
        weighted_sum += score * weight
        weight_total += weight
        demo = " [demo data]" if result.demo else ""
        explanation.append(
            f"{result.source}: {score:.0f}/100 (weight {weight:.0%}){demo}"
        )

    final = round(weighted_sum / weight_total) if weight_total else 0
    verdict = (
        "Clean" if final < 10 else
        "Low" if final < 30 else
        "Medium" if final < 55 else
        "High" if final < 80 else
        "Critical"
    )
    return RiskAssessment(score=final, verdict=verdict, explanation=explanation)
