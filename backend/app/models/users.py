import datetime as dt
from sqlalchemy import Column, Integer, String, DateTime, Enum, Boolean
import enum

from app.database import Base


class Role(str, enum.Enum):
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    VIEWER = "VIEWER"


class AppUser(Base):
    """
    Application account for a human using this toolkit. Unrelated to any
    Active Directory account discovered during an assessment.
    """
    __tablename__ = "app_users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)
    role = Column(Enum(Role), nullable=False, default=Role.VIEWER)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=dt.datetime.utcnow)
