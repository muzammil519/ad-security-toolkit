"""
Phase 4: Attack Path Analysis (analysis only — never exploits a path).

Reuses the same DomainGraph as privilege_analysis so the two modules can
never disagree about topology. Produces both:
  - Finding rows (category=ATTACK_PATH) for multi-hop (depth > 1) paths
    that reach a privileged group
  - a structured list of paths for the /api/attack-paths endpoint, used by
    the (future) graph visualization
"""
from sqlalchemy.orm import Session

from app.models.ad_objects import ADPrincipal, ADGroup
from app.models.findings import Severity, Category
from app.services.graph import DomainGraph
from app.services.findings_engine import upsert_finding


def _label(dn, principals, groups):
    if dn in principals:
        return principals[dn].sam_account_name
    if dn in groups:
        return groups[dn].sam_account_name
    return dn


def run_attack_path_analysis(db: Session):
    graph = DomainGraph(db)
    principals = {p.distinguished_name: p for p in db.query(ADPrincipal).all()}
    groups = {g.distinguished_name: g for g in db.query(ADGroup).all()}

    structured_paths = []
    findings_created = 0

    # Only start traversal from non-privileged, enabled, "interesting" starting points:
    # regular users and computers (not already-privileged accounts, not disabled).
    starting_points = [
        dn for dn, p in principals.items()
        if p.enabled and dn not in graph.privileged_group_dns
    ]

    for dn in starting_points:
        paths = graph.is_effectively_privileged(dn)
        for path in paths:
            if len(path) <= 1:
                continue  # direct membership is handled/reported by privilege_analysis, not a "path"

            hop_count = len(path)
            risk = "CRITICAL" if hop_count <= 2 else ("HIGH" if hop_count <= 4 else "MEDIUM")

            readable_hops = []
            for (frm, to, label) in path:
                readable_hops.append({
                    "from": frm, "from_label": _label(frm, principals, groups),
                    "to": to, "to_label": _label(to, principals, groups),
                    "relationship": label,
                })

            target_group_dn = path[-1][1]
            target_group_name = _label(target_group_dn, principals, groups)
            start_label = _label(dn, principals, groups)

            structured_paths.append({
                "start_dn": dn, "start_label": start_label,
                "target_dn": target_group_dn, "target_label": target_group_name,
                "risk": risk, "hops": readable_hops,
            })

            upsert_finding(
                db,
                rule_id=f"ATTACK_PATH_{hop_count}HOP",
                title=f"Privilege escalation path from {start_label} to {target_group_name}",
                severity=Severity[risk], category=Category.ATTACK_PATH,
                affected_object_dn=dn, affected_object_name=start_label,
                evidence=" -> ".join(
                    [readable_hops[0]["from_label"]] + [h["to_label"] for h in readable_hops]
                ),
                risk_explanation=f"A {hop_count}-hop chain of group memberships and/or permissions connects "
                                  f"{start_label} to {target_group_name}, a Tier-0 privileged group. Each "
                                  "individual hop may look reasonable in isolation, which is why these chains "
                                  "are frequently missed in manual reviews.",
                business_impact="Compromise of the starting account can realistically lead to full domain "
                                 "compromise via this chain, not just compromise of the starting account itself.",
                recommendation="Break the chain at its weakest, least-necessary hop — typically by removing an "
                                "unnecessary nested group membership or a dangerous ACL grant identified along "
                                "the path.",
            )
            findings_created += 1

    db.commit()
    return {"paths_found": len(structured_paths), "findings_created": findings_created}, structured_paths
