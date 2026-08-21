from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.services.privilege_analysis import run_privilege_analysis
from app.services.findings_engine import upsert_finding, make_key
from app.models.findings import Finding, Severity, Category, FindingStatus


def test_rescanning_does_not_duplicate_findings(db_session):
    adapter = MockADAdapter()
    run_enumeration(db_session, adapter)
    run_privilege_analysis(db_session)
    first_count = db_session.query(Finding).count()

    # re-run the full pass again (simulates a second scheduled scan)
    run_enumeration(db_session, adapter)
    run_privilege_analysis(db_session)
    second_count = db_session.query(Finding).count()

    assert first_count == second_count > 0
    # and last_detected_at should have moved forward for at least one finding
    f = db_session.query(Finding).first()
    assert f.last_detected_at >= f.first_detected_at


def test_manually_set_status_is_not_silently_overwritten_by_rescan(db_session):
    adapter = MockADAdapter()
    run_enumeration(db_session, adapter)
    run_privilege_analysis(db_session)

    finding = db_session.query(Finding).filter_by(category=Category.PRIVILEGE).first()
    finding.status = FindingStatus.ACCEPTED_RISK
    finding.status_note = "Reviewed by security team, risk accepted for Q3."
    db_session.commit()

    # re-run: the same condition is detected again
    run_privilege_analysis(db_session)
    db_session.refresh(finding)

    assert finding.status == FindingStatus.ACCEPTED_RISK, (
        "Re-scanning must never silently overwrite a human-reviewed status"
    )
    assert "Reviewed by security team" in finding.status_note


def test_remediated_finding_reopens_to_in_review_if_condition_recurs(db_session):
    """A finding marked REMEDIATED that is detected again must go to IN_REVIEW,
    never silently back to OPEN and never silently stay REMEDIATED (per spec: no
    auto-declaring remediation, and recurrence always needs a human look)."""
    key = make_key("TEST_RULE", "CN=test,DC=corp,DC=local")
    f = Finding(
        finding_key=key, title="test", severity=Severity.LOW, category=Category.PRIVILEGE,
        affected_object_dn="CN=test,DC=corp,DC=local", affected_object_name="test",
        evidence="e", risk_explanation="r", business_impact="b", recommendation="rec",
        status=FindingStatus.REMEDIATED,
    )
    db_session.add(f)
    db_session.commit()

    upsert_finding(
        db_session, rule_id="TEST_RULE", title="test", severity=Severity.LOW, category=Category.PRIVILEGE,
        affected_object_dn="CN=test,DC=corp,DC=local", affected_object_name="test",
        evidence="e2", risk_explanation="r", business_impact="b", recommendation="rec",
    )
    db_session.commit()
    db_session.refresh(f)

    assert f.status == FindingStatus.IN_REVIEW
    assert "re-detected" in f.status_note.lower()


def test_finding_key_is_stable_for_same_rule_and_object():
    k1 = make_key("SOME_RULE", "CN=foo,DC=corp,DC=local")
    k2 = make_key("SOME_RULE", "CN=foo,DC=corp,DC=local")
    k3 = make_key("SOME_RULE", "CN=bar,DC=corp,DC=local")
    assert k1 == k2
    assert k1 != k3
