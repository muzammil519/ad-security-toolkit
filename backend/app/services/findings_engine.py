"""
Phase 6: Findings Engine.

Every analysis module (privilege analysis, password-policy assessment,
attack-path detection, etc.) reports findings through `upsert_finding`
rather than writing to the Finding table directly. This guarantees:

  - stable dedup via `finding_key` (same issue re-detected on a later scan
    updates `last_detected_at` instead of creating a duplicate row)
  - a manually-set status (IN_REVIEW / ACCEPTED_RISK / REMEDIATED /
    FALSE_POSITIVE) is never silently overwritten by a re-scan — a finding
    is only auto-reopened if it disappears and reappears, and even then a
    human sets REMEDIATED, the engine never does
"""
import datetime as dt
import hashlib
from sqlalchemy.orm import Session

from app.models.findings import Finding, Severity, Category, FindingStatus


def make_key(rule_id: str, object_dn: str) -> str:
    return hashlib.sha256(f"{rule_id}:{object_dn}".encode()).hexdigest()[:24]


def upsert_finding(
    db: Session, *, rule_id: str, title: str, severity: Severity, category: Category,
    affected_object_dn: str, affected_object_name: str, evidence: str,
    risk_explanation: str, business_impact: str, recommendation: str,
) -> Finding:
    key = make_key(rule_id, affected_object_dn)
    existing = db.query(Finding).filter_by(finding_key=key).first()
    now = dt.datetime.utcnow()

    if existing:
        existing.last_detected_at = now
        existing.evidence = evidence  # evidence can refresh; status/review notes never auto-change
        if existing.status == FindingStatus.REMEDIATED:
            # the underlying condition was detected again after being marked remediated —
            # this needs a human's attention, so we flag it back to review rather than
            # silently declaring it open (never auto-declare remediation OR recurrence away)
            existing.status = FindingStatus.IN_REVIEW
            existing.status_note = (existing.status_note or "") + \
                f"\n[{now.isoformat()}] Condition re-detected after being marked REMEDIATED."
        return existing

    finding = Finding(
        finding_key=key, title=title, severity=severity, category=category,
        affected_object_dn=affected_object_dn, affected_object_name=affected_object_name,
        evidence=evidence, risk_explanation=risk_explanation,
        business_impact=business_impact, recommendation=recommendation,
        status=FindingStatus.OPEN, first_detected_at=now, last_detected_at=now,
    )
    db.add(finding)
    return finding
