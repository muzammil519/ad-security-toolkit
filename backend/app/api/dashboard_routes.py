from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models.users import Role, AppUser
from app.models.ad_objects import ADPrincipal, ADGroup, Domain
from app.models.findings import Finding, Severity, FindingStatus, Category
from app.auth.dependencies import require_role
from app.services.security_score import compute_security_score

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    domain = db.query(Domain).first()

    total_users = db.query(ADPrincipal).filter_by(object_type="user").count()
    total_service_accounts = db.query(ADPrincipal).filter_by(object_type="service_account").count()
    total_computers = db.query(ADPrincipal).filter_by(object_type="computer").count()
    total_groups = db.query(ADGroup).count()
    privileged_groups = db.query(ADGroup).filter_by(is_privileged_builtin=True).count()
    disabled_accounts = db.query(ADPrincipal).filter_by(enabled=False).count()

    score = compute_security_score(db)

    open_statuses = [FindingStatus.OPEN, FindingStatus.IN_REVIEW]
    findings_by_severity = dict(
        db.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.status.in_(open_statuses))
        .group_by(Finding.severity).all()
    )
    findings_by_category = dict(
        db.query(Finding.category, func.count(Finding.id))
        .filter(Finding.status.in_(open_statuses))
        .group_by(Finding.category).all()
    )

    top_risky = (
        db.query(Finding.affected_object_name, func.count(Finding.id).label("cnt"))
        .filter(Finding.status.in_(open_statuses))
        .group_by(Finding.affected_object_name)
        .order_by(func.count(Finding.id).desc())
        .limit(10).all()
    )

    return {
        "domain": {
            "name": domain.name if domain else None,
            "functional_level": domain.functional_level if domain else None,
            "last_enumerated_at": domain.last_enumerated_at if domain else None,
        },
        "object_counts": {
            "users": total_users, "service_accounts": total_service_accounts,
            "computers": total_computers, "groups": total_groups,
            "privileged_groups": privileged_groups, "disabled_accounts": disabled_accounts,
        },
        "security_score": score,
        "findings_by_severity": {k.value: v for k, v in findings_by_severity.items()},
        "findings_by_category": {k.value: v for k, v in findings_by_category.items()},
        "top_risky_objects": [{"name": n, "finding_count": c} for n, c in top_risky],
    }
