"""Domain scoring.

A single 0–100 number, where 100 is healthy. The weighting is deliberately blunt
and published, so an administrator can see what is dragging the score down
instead of arguing with a black box.
"""

from __future__ import annotations

from adsaudit.models import Finding, Severity

__all__ = ["domain_score", "grade", "WEIGHTS"]

WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def domain_score(findings: list[Finding]) -> int:
    """100 minus the weighted penalty, floored at 0."""
    penalty = sum(WEIGHTS[finding.severity] for finding in findings)
    return max(0, 100 - penalty)


def grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    if score >= 20:
        return "E"
    return "F"
