from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.models.ad_objects import Domain, ADPrincipal, ADGroup, ACLEntry, group_memberships


def test_enumeration_populates_all_object_types(db_session):
    adapter = MockADAdapter()
    result = run_enumeration(db_session, adapter)

    assert result.principals > 0
    assert result.groups > 0
    assert result.memberships > 0
    assert result.acls > 0
    assert result.finished_at is not None
    assert result.finished_at >= result.started_at

    # domain + policy metadata actually persisted
    domain = db_session.query(Domain).first()
    assert domain is not None
    assert domain.name == "corp.local"
    assert domain.min_password_length == 7  # intentionally weak in the mock lab

    # a couple of known planted objects exist
    da_group = db_session.query(ADGroup).filter_by(sam_account_name="Domain Admins").first()
    assert da_group is not None
    assert da_group.is_privileged_builtin is True

    svc_admin = db_session.query(ADPrincipal).filter_by(sam_account_name="svc-legacy-admin").first()
    assert svc_admin is not None
    assert svc_admin.is_service_account is True


def test_enumeration_is_read_only_and_idempotent(db_session):
    """Running enumeration twice must not duplicate rows (it fully replaces the snapshot)."""
    adapter = MockADAdapter()
    run_enumeration(db_session, adapter)
    first_principal_count = db_session.query(ADPrincipal).count()
    first_membership_count = db_session.query(group_memberships).count()

    run_enumeration(db_session, adapter)
    second_principal_count = db_session.query(ADPrincipal).count()
    second_membership_count = db_session.query(group_memberships).count()

    assert first_principal_count == second_principal_count
    assert first_membership_count == second_membership_count


def test_mock_adapter_never_exposes_a_write_method():
    """Contract check: the adapter interface has no write/modify/delete methods."""
    adapter = MockADAdapter()
    forbidden_substrings = ("set_", "delete_", "modify_", "write_", "update_", "change_password")
    for attr in dir(adapter):
        if attr.startswith("_"):
            continue
        assert not any(f in attr.lower() for f in forbidden_substrings), (
            f"Adapter exposes a non-read method: {attr}"
        )
