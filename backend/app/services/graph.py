"""
Builds an in-memory directed graph of the domain from the current snapshot:

  member --MemberOf--> group
  trustee --<Right>--> target        (from dangerous ACL entries)

This same graph powers both privilege analysis (Phase 3) and attack-path
detection (Phase 4), so the two modules can never disagree about topology.

Traversal is bounded (max depth + visited-set) to guarantee termination on
cyclic or malformed group nesting, per the reliability requirements.
"""
from collections import defaultdict
from sqlalchemy.orm import Session

from app.models.ad_objects import ADGroup, ACLEntry, group_memberships

MAX_TRAVERSAL_DEPTH = 12

# ACL rights that grant meaningful control over the target object
DANGEROUS_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner",
    "ForceChangePassword", "AddMember", "WriteProperty(member)",
}


class DomainGraph:
    def __init__(self, db: Session):
        # forward edges: dn -> list[(target_dn, edge_label)]
        self.edges = defaultdict(list)
        # reverse edges for "who can reach X"
        self.reverse_edges = defaultdict(list)
        self.privileged_group_dns = set()
        self._load(db)

    def _load(self, db: Session):
        for g in db.query(ADGroup).filter_by(is_privileged_builtin=True).all():
            self.privileged_group_dns.add(g.distinguished_name)

        for row in db.execute(group_memberships.select()):
            self._add_edge(row.member_dn, row.group_dn, "MemberOf")

        for acl in db.query(ACLEntry).filter(ACLEntry.right.in_(DANGEROUS_RIGHTS)).all():
            self._add_edge(acl.trustee_dn, acl.target_dn, acl.right)

    def _add_edge(self, src, dst, label):
        self.edges[src].append((dst, label))
        self.reverse_edges[dst].append((src, label))

    def bfs_paths_to_targets(self, start_dn: str, target_dns: set):
        """
        Returns list of paths (each a list of (from_dn, to_dn, edge_label)) from
        start_dn to any node in target_dns, bounded by MAX_TRAVERSAL_DEPTH and a
        visited set to prevent cycles / explosion.
        """
        paths = []
        visited = {start_dn}
        queue = [(start_dn, [])]
        depth = 0
        while queue and depth < MAX_TRAVERSAL_DEPTH:
            next_queue = []
            for node, path_so_far in queue:
                for (nxt, label) in self.edges.get(node, []):
                    if nxt in target_dns:
                        paths.append(path_so_far + [(node, nxt, label)])
                        continue
                    if nxt not in visited:
                        visited.add(nxt)
                        next_queue.append((nxt, path_so_far + [(node, nxt, label)]))
            queue = next_queue
            depth += 1
        return paths

    def is_effectively_privileged(self, dn: str):
        """Returns the list of paths (edge chains) from dn to any privileged builtin group."""
        return self.bfs_paths_to_targets(dn, self.privileged_group_dns)
