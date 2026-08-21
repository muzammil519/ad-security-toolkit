"""
Adapter contract for any Active Directory data source.

Every method here is READ-ONLY by design and contract. An adapter must never
expose a method that writes to, modifies, or deletes objects in a directory.
The mock adapter (adapters/mock_adapter.py) satisfies this contract with
generated sample data so the platform is usable with no lab available.

A future `ldap_adapter.py` would implement this same interface using
read-only LDAP/LDAPS bind + search calls (e.g. via ldap3), with:
  - enforced connection timeouts
  - bounded page sizes for paged search
  - no write/modify/delete operations exposed anywhere
  - structured logging of every query issued
"""
from abc import ABC, abstractmethod
from typing import TypedDict, List


class DomainInfo(TypedDict):
    name: str
    netbios_name: str
    domain_sid: str
    functional_level: str
    min_password_length: int
    password_complexity_enabled: bool
    max_password_age_days: int
    password_history_count: int
    lockout_threshold: int
    lockout_duration_minutes: int


class ADSourceAdapter(ABC):
    @abstractmethod
    def get_domain_info(self) -> DomainInfo: ...

    @abstractmethod
    def get_organizational_units(self) -> List[dict]: ...

    @abstractmethod
    def get_principals(self) -> List[dict]:
        """Users, computers, and service accounts (unified 'principal' records)."""
        ...

    @abstractmethod
    def get_groups(self) -> List[dict]: ...

    @abstractmethod
    def get_group_memberships(self) -> List[dict]:
        """List of {member_dn, group_dn} pairs, including nested memberships as given by the source."""
        ...

    @abstractmethod
    def get_acl_entries(self) -> List[dict]:
        """Interesting/dangerous ACEs only — not a full security descriptor dump."""
        ...

    @abstractmethod
    def get_gpos(self) -> List[dict]: ...

    @abstractmethod
    def get_trusts(self) -> List[dict]: ...
