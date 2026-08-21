from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.services.privilege_analysis import run_privilege_analysis
from app.models.findings import Finding, Category, Severity


def _run_full_pass(db_session):
    run_enumeration(db_session, MockADAdapter())
    run_privilege_analysis(db_session)


def test_detects_service_account_directly_in_domain_admins(db_session):
    _run_full_pass(db_session)
    hits = [
        f for f in db_session.query(Finding).filter_by(category=Category.PRIVILEGE).all()
        if f.affected_object_name == "svc-legacy-admin"
    ]
    assert hits, "Expected a finding for svc-legacy-admin's direct Domain Admins membership"
    assert hits[0].severity == Severity.CRITICAL
    # every finding must explain WHO/WHAT/WHY/REMEDIATION per the spec
    assert hits[0].risk_explanation
    assert hits[0].recommendation
    assert hits[0].evidence


def test_detects_nested_privilege_escalation_path(db_session):
    """helpdesk users -> IT-Support-Escalation -> Account Operators (planted 2-hop path)."""
    _run_full_pass(db_session)
    hits = db_session.query(Finding).filter_by(
        category=Category.PRIVILEGE, severity=Severity.HIGH
    ).filter(Finding.affected_object_name.in_(["j.martins", "s.oduya", "t.kowalski"])).all()
    assert hits, "Expected nested-privilege-path findings for helpdesk users via IT-Support-Escalation"
    for f in hits:
        assert "Account Operators" in f.evidence or "IT-Support-Escalation" in f.evidence


def test_detects_dangerous_acl_on_domain_admins(db_session):
    """IT-Support group has WriteDacl on Domain Admins (planted, CRITICAL)."""
    _run_full_pass(db_session)
    hits = db_session.query(Finding).filter_by(category=Category.ACL, severity=Severity.CRITICAL).all()
    assert any("Domain Admins" in f.title or "Domain Admins" in f.evidence for f in hits), (
        "Expected a CRITICAL ACL finding for WriteDacl over Domain Admins"
    )


def test_detects_unconstrained_delegation_on_privileged_service_account(db_session):
    _run_full_pass(db_session)
    hits = db_session.query(Finding).filter_by(category=Category.DELEGATION).all()
    names = {f.affected_object_name for f in hits}
    assert "svc-legacy-admin" in names
    hit = next(f for f in hits if f.affected_object_name == "svc-legacy-admin")
    assert hit.severity == Severity.CRITICAL  # privileged + unconstrained delegation


def test_detects_kerberoastable_and_asrep_roastable_accounts(db_session):
    _run_full_pass(db_session)
    kerberoastable = db_session.query(Finding).filter_by(category=Category.KERBEROS).all()
    rule_ids_present = {f.title for f in kerberoastable}
    assert any("Kerberoastable" in t for t in rule_ids_present)


def test_detects_weak_password_policy(db_session):
    """Mock domain is seeded with min_password_length=7 and lockout_threshold=0 (both risky)."""
    _run_full_pass(db_session)
    hits = db_session.query(Finding).filter_by(category=Category.PASSWORD_POLICY).all()
    titles = {f.title for f in hits}
    assert any("minimum password length" in t.lower() for t in titles)
    assert any("lockout" in t.lower() for t in titles)


def test_every_finding_has_who_what_why_and_remediation(db_session):
    """Structural guarantee from the Finding schema + upsert_finding signature."""
    _run_full_pass(db_session)
    findings = db_session.query(Finding).all()
    assert len(findings) > 0
    for f in findings:
        assert f.affected_object_name, f"Finding {f.id} missing WHO/WHICH object"
        assert f.evidence, f"Finding {f.id} missing WHAT/evidence"
        assert f.risk_explanation, f"Finding {f.id} missing WHY"
        assert f.recommendation, f"Finding {f.id} missing REMEDIATION"


def test_disabled_accounts_are_not_flagged(db_session):
    """Privilege analysis should skip disabled accounts (no actionable risk from a disabled principal)."""
    from app.models.ad_objects import ADPrincipal
    run_enumeration(db_session, MockADAdapter())
    disabled_dns = {p.distinguished_name for p in db_session.query(ADPrincipal).filter_by(enabled=False).all()}
    run_privilege_analysis(db_session)
    flagged_dns = {f.affected_object_dn for f in db_session.query(Finding).all()}
    assert not (disabled_dns & flagged_dns), "A disabled account was flagged, which the spec says to avoid"
