from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.services.attack_path import run_attack_path_analysis
from app.services.graph import DomainGraph, MAX_TRAVERSAL_DEPTH


def test_finds_the_planted_multi_hop_path(db_session):
    run_enumeration(db_session, MockADAdapter())
    summary, paths = run_attack_path_analysis(db_session)

    assert summary["paths_found"] > 0
    helpdesk_paths = [p for p in paths if p["start_label"] in ("j.martins", "s.oduya", "t.kowalski")]
    assert helpdesk_paths, "Expected the helpdesk -> IT-Support-Escalation -> Account Operators path"
    for p in helpdesk_paths:
        assert p["target_label"] == "Account Operators"
        assert len(p["hops"]) >= 2
        assert p["risk"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def test_graph_traversal_is_bounded_against_cycles(db_session):
    """Even a maliciously/accidentally cyclic membership graph must terminate."""
    from app.models.ad_objects import ADGroup, group_memberships
    run_enumeration(db_session, MockADAdapter())

    # inject a group membership cycle: A -> B -> A
    g1 = ADGroup(distinguished_name="CN=CycleA,DC=corp,DC=local", sam_account_name="CycleA")
    g2 = ADGroup(distinguished_name="CN=CycleB,DC=corp,DC=local", sam_account_name="CycleB")
    db_session.add_all([g1, g2])
    db_session.flush()
    db_session.execute(group_memberships.insert().values(
        member_dn="CN=CycleA,DC=corp,DC=local", group_dn="CN=CycleB,DC=corp,DC=local"))
    db_session.execute(group_memberships.insert().values(
        member_dn="CN=CycleB,DC=corp,DC=local", group_dn="CN=CycleA,DC=corp,DC=local"))
    db_session.commit()

    graph = DomainGraph(db_session)
    # must terminate (test itself times out via pytest-timeout absence is fine; assert bound respected)
    paths = graph.bfs_paths_to_targets("CN=CycleA,DC=corp,DC=local", graph.privileged_group_dns)
    assert isinstance(paths, list)  # returned without hanging/exploding
    for p in paths:
        assert len(p) <= MAX_TRAVERSAL_DEPTH
