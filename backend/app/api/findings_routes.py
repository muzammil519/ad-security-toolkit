from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import Optional

from app.database import get_db
from app.models.users import Role, AppUser
from app.models.findings import Finding, Severity, Category, FindingStatus
from app.auth.dependencies import require_role
from app.services.audit_log import record

router = APIRouter(prefix="/api/findings", tags=["findings"])


def _serialize(f: Finding):
    return {
        "id": f.id, "finding_key": f.finding_key, "title": f.title,
        "severity": f.severity.value, "category": f.category.value,
        "affected_object_dn": f.affected_object_dn, "affected_object_name": f.affected_object_name,
        "evidence": f.evidence, "risk_explanation": f.risk_explanation,
        "business_impact": f.business_impact, "recommendation": f.recommendation,
        "status": f.status.value, "status_note": f.status_note, "reviewed_by": f.reviewed_by,
        "first_detected_at": f.first_detected_at, "last_detected_at": f.last_detected_at,
    }


@router.get("")
def list_findings(
    severity: Optional[str] = None, category: Optional[str] = None, status_filter: Optional[str] = Query(None, alias="status"),
    user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db),
):
    q = db.query(Finding)
    if severity:
        q = q.filter(Finding.severity == Severity(severity.upper()))
    if category:
        q = q.filter(Finding.category == Category(category.upper()))
    if status_filter:
        q = q.filter(Finding.status == FindingStatus(status_filter.upper()))
    findings = q.order_by(Finding.severity.asc(), Finding.last_detected_at.desc()).all()
    return [_serialize(f) for f in findings]


@router.get("/{finding_id}")
def get_finding(finding_id: int, user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    f = db.query(Finding).get(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    return _serialize(f)


@router.patch("/{finding_id}/status")
def update_status(finding_id: int, status_value: str, note: str = "",
                   user: AppUser = Depends(require_role(Role.SECURITY_ANALYST)),
                   db: Session = Depends(get_db)):
    f = db.query(Finding).get(finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    try:
        new_status = FindingStatus(status_value.upper())
    except ValueError:
        raise HTTPException(400, "Invalid status value")

    old_status = f.status.value
    f.status = new_status
    f.status_note = note
    f.reviewed_by = user.username
    db.commit()

    record(db, user.username, "FINDING_STATUS_CHANGED", target=f.affected_object_name,
           detail=f"{old_status} -> {new_status.value}: {note}")
    return _serialize(f)
