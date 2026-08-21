from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import Role, AppUser
from app.models.audit import AuditLogEntry
from app.auth.dependencies import require_role
from app.services.attack_path import run_attack_path_analysis

router = APIRouter(prefix="/api", tags=["graph", "audit"])


@router.get("/attack-paths")
def get_attack_paths(user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    """Recomputes and returns structured attack paths for graph visualization (read-only, idempotent)."""
    _summary, paths = run_attack_path_analysis(db)
    paths.sort(key=lambda p: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[p["risk"]])
    return paths


@router.get("/audit-log")
def get_audit_log(limit: int = 200, user: AppUser = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db)):
    entries = db.query(AuditLogEntry).order_by(AuditLogEntry.timestamp.desc()).limit(limit).all()
    return [{
        "timestamp": e.timestamp, "username": e.username, "action": e.action,
        "target": e.target, "result": e.result, "detail": e.detail,
    } for e in entries]
