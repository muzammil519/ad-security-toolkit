"""
Phase 9: Security Score.

A simple, fully-explainable deduction model — never an opaque/AI-generated
number. Score starts at 100 and loses points per open finding, weighted by
severity. Every point lost is attributable to a specific, named reason.
"""
from sqlalchemy.orm import Session

from app.config import settings
from app.models.findings import Finding, Severity, FindingStatus

WEIGHTS = {
    Severity.CRITICAL: settings.SCORE_WEIGHT_CRITICAL,
    Severity.HIGH: settings.SCORE_WEIGHT_HIGH,
    Severity.MEDIUM: settings.SCORE_WEIGHT_MEDIUM,
    Severity.LOW: settings.SCORE_WEIGHT_LOW,
}

# Only OPEN and IN_REVIEW findings count against the score.
# ACCEPTED_RISK, REMEDIATED, and FALSE_POSITIVE do not, by design —
# an accepted risk is a documented business decision, not a live gap.
SCORING_STATUSES = {FindingStatus.OPEN, FindingStatus.IN_REVIEW}


def compute_security_score(db: Session) -> dict:
    findings = db.query(Finding).filter(Finding.status.in_(SCORING_STATUSES)).all()

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    deduction = 0
    reasons = []

    by_severity = {}
    for f in findings:
        by_severity.setdefault(f.severity, []).append(f)
        counts[f.severity.value] += 1
        deduction += WEIGHTS[f.severity]

    score = max(0, 100 - deduction)

    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
        n = counts[sev.value]
        if n:
            reasons.append(f"{n} {sev.value.lower()} finding{'s' if n != 1 else ''} "
                            f"(-{WEIGHTS[sev] * n} points, {WEIGHTS[sev]} pts each)")

    return {
        "score": score,
        "max_score": 100,
        "counts_by_severity": counts,
        "total_deduction": deduction,
        "reasons": reasons or ["No open or in-review findings — nothing currently deducting from the score."],
    }
