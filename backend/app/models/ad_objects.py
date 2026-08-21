"""
Read-only representations of Active Directory objects collected during an
enumeration pass. Nothing here ever stores plaintext credentials. Password
fields are limited to policy metadata (e.g. "PASSWD_NOTREQD" flag), never
secrets.
"""
import datetime as dt
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, ForeignKey, Text, Table
)
from sqlalchemy.orm import relationship

from app.database import Base

# Many-to-many: AD group membership (user/computer/group -> group)
group_memberships = Table(
    "group_memberships",
    Base.metadata,
    Column("member_dn", String, ForeignKey("ad_principals.distinguished_name"), primary_key=True),
    Column("group_dn", String, ForeignKey("ad_groups.distinguished_name"), primary_key=True),
)


class Domain(Base):
    __tablename__ = "domains"
    id = Column(Integer, primary_key=True)
    name = Column(String, unique=True, nullable=False)
    netbios_name = Column(String)
    domain_sid = Column(String)
    functional_level = Column(String)

    # Password / account policy metadata (no secrets)
    min_password_length = Column(Integer)
    password_complexity_enabled = Column(Boolean)
    max_password_age_days = Column(Integer)
    password_history_count = Column(Integer)
    lockout_threshold = Column(Integer)
    lockout_duration_minutes = Column(Integer)

    last_enumerated_at = Column(DateTime)


class OrganizationalUnit(Base):
    __tablename__ = "organizational_units"
    id = Column(Integer, primary_key=True)
    distinguished_name = Column(String, unique=True, nullable=False)
    name = Column(String, nullable=False)
    parent_dn = Column(String, nullable=True)
    gplink_count = Column(Integer, default=0)


class ADPrincipal(Base):
    """Base table for anything that can be a group member: user or computer."""
    __tablename__ = "ad_principals"
    distinguished_name = Column(String, primary_key=True)
    object_type = Column(String, nullable=False)  # "user" | "computer" | "service_account"
    sam_account_name = Column(String, nullable=False, index=True)
    ou_dn = Column(String, ForeignKey("organizational_units.distinguished_name"), nullable=True)

    enabled = Column(Boolean, default=True)
    is_service_account = Column(Boolean, default=False)

    # Account flags (safe metadata, never secrets)
    password_never_expires = Column(Boolean, default=False)
    password_not_required = Column(Boolean, default=False)
    smartcard_required = Column(Boolean, default=False)
    trusted_for_delegation = Column(Boolean, default=False)          # unconstrained delegation
    trusted_to_auth_for_delegation = Column(Boolean, default=False)  # constrained delegation
    does_not_require_preauth = Column(Boolean, default=False)        # AS-REP roastable

    spns = Column(Text, default="")  # comma-separated SPNs; presence -> Kerberoastable if privileged

    last_logon_at = Column(DateTime, nullable=True)
    password_last_set_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=dt.datetime.utcnow)

    admin_count = Column(Boolean, default=False)  # AdminSDHolder-protected

    groups = relationship(
        "ADGroup",
        secondary=group_memberships,
        primaryjoin=distinguished_name == group_memberships.c.member_dn,
        secondaryjoin="ADGroup.distinguished_name == group_memberships.c.group_dn",
        back_populates="members",
    )


class ADGroup(Base):
    __tablename__ = "ad_groups"
    distinguished_name = Column(String, primary_key=True)
    sam_account_name = Column(String, nullable=False, index=True)
    ou_dn = Column(String, ForeignKey("organizational_units.distinguished_name"), nullable=True)
    scope = Column(String, default="Global")  # Global | DomainLocal | Universal
    is_privileged_builtin = Column(Boolean, default=False)  # Domain Admins, Enterprise Admins, etc.
    description = Column(Text, default="")

    members = relationship(
        "ADPrincipal",
        secondary=group_memberships,
        primaryjoin=distinguished_name == group_memberships.c.group_dn,
        secondaryjoin="ADPrincipal.distinguished_name == group_memberships.c.member_dn",
        back_populates="groups",
    )


class ACLEntry(Base):
    """A single dangerous/interesting ACE collected against an object."""
    __tablename__ = "acl_entries"
    id = Column(Integer, primary_key=True)
    target_dn = Column(String, nullable=False, index=True)   # object the ACE is on
    trustee_dn = Column(String, nullable=False, index=True)  # who has the right
    right = Column(String, nullable=False)  # e.g. GenericAll, GenericWrite, WriteDacl, WriteOwner,
                                             # ForceChangePassword, AddMember, WriteProperty(member)
    inherited = Column(Boolean, default=False)


class GPO(Base):
    __tablename__ = "gpos"
    id = Column(Integer, primary_key=True)
    gpo_guid = Column(String, unique=True)
    name = Column(String, nullable=False)
    linked_ou_dns = Column(Text, default="")  # comma-separated
    modify_rights_dns = Column(Text, default="")  # comma-separated principals who can edit this GPO


class Trust(Base):
    __tablename__ = "trusts"
    id = Column(Integer, primary_key=True)
    trusting_domain = Column(String, nullable=False)
    trusted_domain = Column(String, nullable=False)
    trust_type = Column(String)       # External | Forest | Realm | Shortcut
    trust_direction = Column(String)  # Inbound | Outbound | Bidirectional
    sid_filtering_enabled = Column(Boolean, default=True)
    is_transitive = Column(Boolean, default=True)
