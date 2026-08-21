import datetime as dt
from sqlalchemy import Column, Integer, String, DateTime, Text

from app.database import Base


class AuditLogEntry(Base):
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=dt.datetime.utcnow, index=True)
    username = Column(String, nullable=False)
    action = Column(String, nullable=False)   # e.g. "ASSESSMENT_STARTED", "FINDING_STATUS_CHANGED"
    target = Column(String, nullable=True)
    result = Column(String, default="SUCCESS")  # SUCCESS | FAILURE
    detail = Column(Text, default="")
