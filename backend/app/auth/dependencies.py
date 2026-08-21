"""
Every protected endpoint depends on `require_role(...)`, which independently
verifies the JWT and the caller's role server-side. The frontend's UI hiding
of buttons/menus is a UX convenience only — it is never trusted as the
authorization boundary; that boundary lives entirely here.
"""
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.database import get_db
from app.auth.security import decode_access_token
from app.models.users import AppUser, Role

# HTTPBearer (not OAuth2PasswordBearer): /api/auth/login takes a JSON body,
# not an OAuth2 form-encoded grant, so Swagger's OAuth2 Authorize dialog would
# POST the wrong content-type to it. HTTPBearer just gives Swagger a plain
# "paste your token" field instead, which matches how login actually works.
bearer_scheme = HTTPBearer(auto_error=False)

# Roles that satisfy each required role, per the permission table in the spec:
# ADMIN can do everything a SECURITY_ANALYST or VIEWER can; SECURITY_ANALYST
# can do everything a VIEWER can.
ROLE_HIERARCHY = {
    Role.VIEWER: {Role.VIEWER, Role.SECURITY_ANALYST, Role.ADMIN},
    Role.SECURITY_ANALYST: {Role.SECURITY_ANALYST, Role.ADMIN},
    Role.ADMIN: {Role.ADMIN},
}


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
                      db: Session = Depends(get_db)) -> AppUser:
    # auto_error=False so a missing/malformed Authorization header falls through
    # to here and gets a 401 (not authenticated), matching require_role's 403
    # (authenticated but insufficient role) — the two must stay distinguishable.
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    payload = decode_access_token(creds.credentials)
    if not payload:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
    user = db.query(AppUser).filter_by(username=payload.get("sub")).first()
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found or inactive")
    return user


def require_role(minimum_role: Role):
    def dependency(user: AppUser = Depends(get_current_user)) -> AppUser:
        if user.role not in ROLE_HIERARCHY[minimum_role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                 f"Requires {minimum_role.value} role or higher")
        return user
    return dependency
