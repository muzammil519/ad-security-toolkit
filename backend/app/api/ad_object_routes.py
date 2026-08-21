from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import Role, AppUser
from app.models.ad_objects import ADPrincipal, ADGroup
from app.auth.dependencies import require_role
from app.services.graph import DomainGraph

router = APIRouter(prefix="/api/ad-objects", tags=["ad-objects"])


def _principal_dict(p: ADPrincipal, graph: DomainGraph):
    return {
        "dn": p.distinguished_name, "sam_account_name": p.sam_account_name,
        "object_type": p.object_type, "enabled": p.enabled,
        "is_service_account": p.is_service_account,
        "password_never_expires": p.password_never_expires,
        "trusted_for_delegation": p.trusted_for_delegation,
        "spns": p.spns, "last_logon_at": p.last_logon_at,
        "admin_count": p.admin_count,
        "effectively_privileged": bool(graph.is_effectively_privileged(p.distinguished_name)),
    }


@router.get("/principals")
def list_principals(object_type: str = None, user: AppUser = Depends(require_role(Role.VIEWER)),
                     db: Session = Depends(get_db)):
    graph = DomainGraph(db)
    q = db.query(ADPrincipal)
    if object_type:
        q = q.filter_by(object_type=object_type)
    return [_principal_dict(p, graph) for p in q.all()]


@router.get("/principals/{dn}")
def get_principal(dn: str, user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    p = db.query(ADPrincipal).filter_by(distinguished_name=dn).first()
    if not p:
        raise HTTPException(404, "Principal not found")
    graph = DomainGraph(db)
    result = _principal_dict(p, graph)
    result["group_memberships"] = [g.sam_account_name for g in p.groups]
    return result


@router.get("/groups")
def list_groups(user: AppUser = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    groups = db.query(ADGroup).all()
    return [{
        "dn": g.distinguished_name, "sam_account_name": g.sam_account_name,
        "scope": g.scope, "is_privileged_builtin": g.is_privileged_builtin,
        "member_count": len(g.members), "description": g.description,
    } for g in groups]
