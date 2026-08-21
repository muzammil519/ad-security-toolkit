from sqlalchemy.orm import Session
from app.models.audit import AuditLogEntry


def record(db: Session, username: str, action: str, target: str = None,
           result: str = "SUCCESS", detail: str = ""):
    entry = AuditLogEntry(username=username, action=action, target=target,
                           result=result, detail=detail)
    db.add(entry)
    db.commit()
    return entry
