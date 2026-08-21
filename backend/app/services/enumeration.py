"""
Phase 1: AD Enumeration.

Pulls data from the configured ADSourceAdapter and persists it into the
local database as a point-in-time snapshot. This module only ever performs
read operations against the adapter and only ever writes to the toolkit's
own local database — never to the directory service itself.
"""
import datetime as dt
from sqlalchemy.orm import Session

from app.adapters.base import ADSourceAdapter
from app.models.ad_objects import (
    Domain, OrganizationalUnit, ADPrincipal, ADGroup, ACLEntry, GPO, Trust,
    group_memberships,
)


class EnumerationResult:
    def __init__(self):
        self.principals = 0
        self.groups = 0
        self.memberships = 0
        self.acls = 0
        self.gpos = 0
        self.trusts = 0
        self.ous = 0
        self.started_at = dt.datetime.utcnow()
        self.finished_at = None


def run_enumeration(db: Session, adapter: ADSourceAdapter) -> EnumerationResult:
    result = EnumerationResult()

    # --- domain + policy ---
    info = adapter.get_domain_info()
    domain = db.query(Domain).filter_by(name=info["name"]).first()
    if not domain:
        domain = Domain(name=info["name"])
        db.add(domain)
    for k, v in info.items():
        setattr(domain, k, v)
    domain.last_enumerated_at = dt.datetime.utcnow()

    # --- OUs ---
    db.query(OrganizationalUnit).delete()
    for ou in adapter.get_organizational_units():
        db.add(OrganizationalUnit(**ou))
        result.ous += 1

    # --- principals (users/computers/service accounts) ---
    db.query(group_memberships).delete()
    db.query(ADPrincipal).delete()
    for p in adapter.get_principals():
        db.add(ADPrincipal(**p))
        result.principals += 1

    # --- groups ---
    db.query(ADGroup).delete()
    for g in adapter.get_groups():
        db.add(ADGroup(**g))
        result.groups += 1

    db.flush()  # ensure principals/groups exist before inserting membership rows

    # --- memberships ---
    for m in adapter.get_group_memberships():
        db.execute(group_memberships.insert().values(
            member_dn=m["member_dn"], group_dn=m["group_dn"]
        ))
        result.memberships += 1

    # --- ACLs ---
    db.query(ACLEntry).delete()
    for a in adapter.get_acl_entries():
        db.add(ACLEntry(**a))
        result.acls += 1

    # --- GPOs ---
    db.query(GPO).delete()
    for g in adapter.get_gpos():
        db.add(GPO(**g))
        result.gpos += 1

    # --- trusts ---
    db.query(Trust).delete()
    for t in adapter.get_trusts():
        db.add(Trust(**t))
        result.trusts += 1

    db.commit()
    result.finished_at = dt.datetime.utcnow()
    return result
