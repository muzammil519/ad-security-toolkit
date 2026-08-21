import datetime as dt
from sqlalchemy import Column, Integer, String, Text, DateTime, Enum
import enum

from app.database import Base


class Severity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, enum.Enum):
    OPEN = "OPEN"
    IN_REVIEW = "IN_REVIEW"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    REMEDIATED = "REMEDIATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class Category(str, enum.Enum):
    PRIVILEGE = "PRIVILEGE"
    PASSWORD_POLICY = "PASSWORD_POLICY"
    STALE_ACCOUNT = "STALE_ACCOUNT"
    DELEGATION = "DELEGATION"
    ACL = "ACL"
    KERBEROS = "KERBEROS"
    GPO = "GPO"
    TRUST = "TRUST"
    ATTACK_PATH = "ATTACK_PATH"


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True)
    finding_key = Column(String, unique=True, index=True)  # stable dedup key, e.g. hash of rule+object
    title = Column(String, nullable=False)
    severity = Column(Enum(Severity), nullable=False)
    category = Column(Enum(Category), nullable=False)

    affected_object_dn = Column(String, nullable=False, index=True)
    affected_object_name = Column(String)

    evidence = Column(Text)             # what was observed
    risk_explanation = Column(Text)     # why it matters
    business_impact = Column(Text)
    recommendation = Column(Text)

    status = Column(Enum(FindingStatus), default=FindingStatus.OPEN, nullable=False)
    status_note = Column(Text, default="")
    reviewed_by = Column(String, nullable=True)

    first_detected_at = Column(DateTime, default=dt.datetime.utcnow)
    last_detected_at = Column(DateTime, default=dt.datetime.utcnow)
