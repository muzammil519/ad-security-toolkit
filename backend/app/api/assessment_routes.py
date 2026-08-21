from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import Role, AppUser
from app.auth.dependencies import require_role
from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.services.privilege_analysis import run_privilege_analysis
from app.services.attack_path import run_attack_path_analysis
from app.services.audit_log import record
from app.config import settings

router = APIRouter(prefix="/api/assessment", tags=["assessment"])


def get_adapter():
    """AD_SOURCE_MODE gate: 'mock' (default, no lab required) or 'ldap' (a
    real, authorized AD environment — see app/adapters/ldap_adapter.py and
    the LDAP_* settings in app/config.py). Either way, enumeration.py and
    every analysis module downstream is unchanged."""
    if settings.AD_SOURCE_MODE == "ldap":
        from app.adapters.ldap_adapter import LdapADAdapter
        return LdapADAdapter()
    return MockADAdapter()


@router.post("/run")
def run_assessment(user: AppUser = Depends(require_role(Role.SECURITY_ANALYST)),
                    db: Session = Depends(get_db)):
    """
    Runs the full safe assessment pipeline: enumerate -> privilege analysis
    -> attack-path analysis. Read-only against the AD source throughout.
    """
    record(db, user.username, "ASSESSMENT_STARTED")

    adapter = get_adapter()
    enum_result = run_enumeration(db, adapter)
    priv_counts = run_privilege_analysis(db)
    path_summary, _paths = run_attack_path_analysis(db)

    record(db, user.username, "ASSESSMENT_COMPLETED", detail=(
        f"principals={enum_result.principals} groups={enum_result.groups} "
        f"privilege_findings={sum(priv_counts.values())} attack_paths={path_summary['paths_found']}"
    ))

    return {
        "enumeration": {
            "principals": enum_result.principals,
            "groups": enum_result.groups,
            "memberships": enum_result.memberships,
            "acls": enum_result.acls,
            "gpos": enum_result.gpos,
            "trusts": enum_result.trusts,
            "ous": enum_result.ous,
            "started_at": enum_result.started_at,
            "finished_at": enum_result.finished_at,
        },
        "privilege_analysis": priv_counts,
        "attack_path_analysis": path_summary,
    }
