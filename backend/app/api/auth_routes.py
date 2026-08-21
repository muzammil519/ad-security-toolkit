from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import AppUser
from app.auth.security import verify_password, create_access_token
from app.schemas.auth import LoginRequest, TokenResponse
from app.services.audit_log import record

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(AppUser).filter_by(username=payload.username).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        record(db, payload.username, "LOGIN", result="FAILURE", detail="Invalid credentials")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")
    if not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Account disabled")

    token = create_access_token(user.username, user.role.value)
    record(db, user.username, "LOGIN", result="SUCCESS")
    return TokenResponse(access_token=token, role=user.role.value, username=user.username)
