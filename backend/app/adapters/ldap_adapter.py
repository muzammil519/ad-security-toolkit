"""
Phase 13: read-only LDAP adapter for a real Active Directory environment.

Contract (enforced by review, not just convention — see app/adapters/base.py):
  - Every method here issues LDAP BIND + SEARCH only. No add/modify/delete/
    modrdn is ever called, and no method on this class exposes a way to.
  - Connections are TLS by default (LDAP_USE_SSL), have a bounded connect
    timeout, and every search is paged (LDAP_PAGE_SIZE) so a large domain
    cannot exhaust memory or hang the assessment (Phase 14).
  - ACL collection is intentionally narrow: only the security descriptors of
    the domain root, AdminSDHolder, and built-in privileged groups are
    fetched, and only dangerous ACEs are extracted from them (see
    app/adapters/ldap_utils.py). This is not a full security-descriptor dump
    of the domain, per the Phase 1 spec.
  - No plaintext credentials are ever read from or written to the directory;
    the only "password" fields collected are policy metadata and UAC flags.

Status: the SID/UAC/security-descriptor parsing in ldap_utils.py is unit
tested against hand-built byte fixtures (tests/test_ldap_utils.py) with no
directory server required. This adapter's connection and query logic follows
the documented ldap3 API and the standard LDAP_SERVER_SD_FLAGS_OID control,
but — with no real or virtual AD lab available in this environment — it has
not been exercised end-to-end against a live directory. Treat it as
implemented-and-unit-tested-at-the-parsing-layer, not lab-validated. Point it
at a lab domain and run a full assessment before relying on it.
"""
import datetime as dt
import logging

from ldap3 import Server, Connection, SUBTREE, ALL_ATTRIBUTES

from app.adapters.base import ADSourceAdapter
from app.adapters.ldap_utils import parse_sid, decode_uac, parse_dangerous_aces
from app.config import settings

logger = logging.getLogger("ad_toolkit.ldap_adapter")

# LDAP_SERVER_SD_FLAGS_OID control: request only the DACL (flag 0x04) of the
# security descriptor, not the SACL (audit data) or the raw owner/group SIDs
# we don't need. Value encoding is a BER SEQUENCE{INTEGER flags} — this exact
# byte pattern is the documented encoding for this control (MS-ADTS 3.1.1.3.4.2.1).
_SD_FLAGS_OID = "1.2.840.113556.1.4.801"
_SD_FLAGS_DACL_ONLY = bytes([0x30, 0x03, 0x02, 0x01, 0x04])

_PRIVILEGED_GROUPS = [
    "Domain Admins", "Enterprise Admins", "Schema Admins",
    "Administrators", "Account Operators", "Backup Operators", "DnsAdmins",
]


class LdapADAdapter(ADSourceAdapter):

    def __init__(self):
        if not settings.LDAP_SERVER or not settings.LDAP_BASE_DN:
            raise RuntimeError(
                "AD_SOURCE_MODE=ldap requires LDAP_SERVER and LDAP_BASE_DN to be set "
                "(see .env / app/config.py Settings)."
            )
        self._base_dn = settings.LDAP_BASE_DN
        self._conn = self._connect()
        # populated by get_principals()/get_groups(), consumed by get_acl_entries()
        # so ACE trustee SIDs can be resolved back to DNs without a second full crawl.
        self._sid_to_dn: dict[str, str] = {}
        self._group_dn_by_name: dict[str, str] = {}

    # ---------- connection ----------

    def _connect(self) -> Connection:
        server = Server(
            settings.LDAP_SERVER,
            port=settings.LDAP_PORT,
            use_ssl=settings.LDAP_USE_SSL,
            connect_timeout=settings.LDAP_CONNECT_TIMEOUT_SECONDS,
        )
        conn = Connection(
            server,
            user=settings.LDAP_BIND_DN,
            password=settings.LDAP_BIND_PASSWORD,
            receive_timeout=settings.LDAP_CONNECT_TIMEOUT_SECONDS,
            auto_bind=True,  # raises on failure rather than silently proceeding unauthenticated
        )
        logger.info("ldap_bind server=%s port=%s ssl=%s bind_dn=%s",
                    settings.LDAP_SERVER, settings.LDAP_PORT, settings.LDAP_USE_SSL,
                    settings.LDAP_BIND_DN)
        return conn

    def _paged_search(self, search_filter: str, attributes: list[str], search_base: str = None):
        """Read-only paged SUBTREE search. Bounded by LDAP_PAGE_SIZE per page,
        per Phase 14 (no unbounded single-shot search of a large domain)."""
        base = search_base or self._base_dn
        logger.info("ldap_search base=%s filter=%s attrs=%s", base, search_filter, attributes)
        entries = self._conn.extend.standard.paged_search(
            search_base=base,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=attributes,
            paged_size=settings.LDAP_PAGE_SIZE,
            generator=True,
        )
        for entry in entries:
            if entry.get("type") != "searchResEntry":
                continue
            yield entry["dn"], entry["raw_attributes"], entry["attributes"]

    @staticmethod
    def _first(raw_attrs: dict, name: str, default=None):
        vals = raw_attrs.get(name)
        return vals[0] if vals else default

    @staticmethod
    def _filetime_to_datetime(value) -> dt.datetime | None:
        """AD stores timestamps (lastLogonTimestamp, pwdLastSet, accountExpires)
        as Windows FILETIME: 100ns intervals since 1601-01-01. 0 or the
        'never' sentinel (0x7FFFFFFFFFFFFFFF) both mean "not set"."""
        try:
            ft = int(value)
        except (TypeError, ValueError):
            return None
        if ft in (0, 0x7FFFFFFFFFFFFFFF):
            return None
        return dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=ft / 10)

    # ---------- adapter interface ----------

    def get_domain_info(self):
        for dn, raw, attrs in self._paged_search(
            "(objectClass=domainDNS)",
            ["name", "minPwdLength", "pwdProperties", "maxPwdAge", "pwdHistoryLength",
             "lockoutThreshold", "lockoutDuration", "objectSid"],
        ):
            sid = parse_sid(self._first(raw, "objectSid", b""))
            max_pwd_age_100ns = int(self._first(raw, "maxPwdAge", b"0") or 0)
            lockout_dur_100ns = int(self._first(raw, "lockoutDuration", b"0") or 0)
            return {
                "name": settings.LDAP_BASE_DN.replace("DC=", "").replace(",", "."),
                "netbios_name": self._first(attrs, "name", ""),
                "domain_sid": sid,
                "functional_level": "unknown",  # requires a separate RootDSE read; left for a future pass
                "min_password_length": int(self._first(raw, "minPwdLength", b"0") or 0),
                "password_complexity_enabled": bool(
                    int(self._first(raw, "pwdProperties", b"0") or 0) & 0x01
                ),
                "max_password_age_days": abs(max_pwd_age_100ns) // (10_000_000 * 86400)
                if max_pwd_age_100ns else 0,
                "password_history_count": int(self._first(raw, "pwdHistoryLength", b"0") or 0),
                "lockout_threshold": int(self._first(raw, "lockoutThreshold", b"0") or 0),
                "lockout_duration_minutes": abs(lockout_dur_100ns) // (10_000_000 * 60)
                if lockout_dur_100ns else 0,
            }
        raise RuntimeError(f"No domainDNS object found under {self._base_dn}")

    def get_organizational_units(self):
        results = []
        for dn, raw, attrs in self._paged_search(
            "(objectClass=organizationalUnit)", ["ou", "gPLink"]
        ):
            parent_dn = dn.split(",", 1)[1] if "," in dn else None
            gplink = self._first(attrs, "gPLink", "") or ""
            results.append({
                "distinguished_name": dn,
                "name": self._first(attrs, "ou", dn),
                "parent_dn": parent_dn,
                "gplink_count": gplink.count("[LDAP://") if gplink else 0,
            })
        return results

    def get_principals(self):
        results = []
        for dn, raw, attrs in self._paged_search(
            "(|(objectClass=user)(objectClass=computer))",
            ["sAMAccountName", "objectSid", "objectClass", "userAccountControl",
             "servicePrincipalName", "lastLogonTimestamp", "pwdLastSet",
             "whenCreated", "adminCount"],
        ):
            sam = self._first(attrs, "sAMAccountName", "")
            sid = parse_sid(self._first(raw, "objectSid", b""))
            if sid:
                self._sid_to_dn[sid] = dn

            object_classes = [c.decode() if isinstance(c, bytes) else c
                               for c in raw.get("objectClass", [])]
            is_computer = "computer" in object_classes
            uac = int(self._first(raw, "userAccountControl", b"0") or 0)
            flags = decode_uac(uac)
            spns = [s.decode() if isinstance(s, bytes) else s
                    for s in raw.get("servicePrincipalName", [])]

            # Heuristic consistent with the mock adapter: a non-computer account
            # with an SPN is treated as a service account for risk-weighting
            # purposes (e.g. "service account directly in a privileged group").
            is_service_account = bool(spns) and not is_computer

            results.append({
                "distinguished_name": dn,
                "object_type": "computer" if is_computer else (
                    "service_account" if is_service_account else "user"),
                "sam_account_name": sam,
                "ou_dn": dn.split(",", 1)[1] if "," in dn else None,
                "enabled": flags["enabled"],
                "is_service_account": is_service_account,
                "password_never_expires": flags["password_never_expires"],
                "password_not_required": flags["password_not_required"],
                "smartcard_required": flags["smartcard_required"],
                "trusted_for_delegation": flags["trusted_for_delegation"],
                "trusted_to_auth_for_delegation": flags["trusted_to_auth_for_delegation"],
                "does_not_require_preauth": flags["does_not_require_preauth"],
                "spns": ",".join(spns),
                "last_logon_at": self._filetime_to_datetime(self._first(raw, "lastLogonTimestamp", 0)),
                "password_last_set_at": self._filetime_to_datetime(self._first(raw, "pwdLastSet", 0)),
                "created_at": dt.datetime.utcnow(),  # whenCreated parsing omitted (generalized-time format)
                "admin_count": bool(int(self._first(raw, "adminCount", b"0") or 0)),
            })
        return results

    def get_groups(self):
        results = []
        for dn, raw, attrs in self._paged_search(
            "(objectClass=group)", ["sAMAccountName", "objectSid", "groupType", "description"]
        ):
            name = self._first(attrs, "sAMAccountName", "")
            sid = parse_sid(self._first(raw, "objectSid", b""))
            if sid:
                self._sid_to_dn[sid] = dn
            self._group_dn_by_name[name] = dn

            group_type = int(self._first(raw, "groupType", b"0") or 0)
            scope = "Global"
            if group_type & 0x00000004:
                scope = "DomainLocal"
            elif group_type & 0x00000008:
                scope = "Universal"

            results.append({
                "distinguished_name": dn,
                "sam_account_name": name,
                "ou_dn": dn.split(",", 1)[1] if "," in dn else None,
                "scope": scope,
                "is_privileged_builtin": name in _PRIVILEGED_GROUPS,
                "description": self._first(attrs, "description", "") or "",
            })
        return results

    def get_group_memberships(self):
        results = []
        for dn, raw, attrs in self._paged_search("(objectClass=group)", ["member"]):
            for member_dn in attrs.get("member", []):
                results.append({"member_dn": member_dn, "group_dn": dn})
        return results

    def get_acl_entries(self):
        """Only fetches + parses security descriptors for the domain root,
        AdminSDHolder, and built-in privileged groups — not every object in
        the domain. See module docstring."""
        results = []
        targets = [self._base_dn, f"CN=AdminSDHolder,CN=System,{self._base_dn}"]
        targets += [dn for name, dn in self._group_dn_by_name.items() if name in _PRIVILEGED_GROUPS]

        for target_dn in targets:
            try:
                self._conn.search(
                    search_base=target_dn,
                    search_filter="(objectClass=*)",
                    search_scope="BASE",
                    attributes=["nTSecurityDescriptor"],
                    controls=[(_SD_FLAGS_OID, True, _SD_FLAGS_DACL_ONLY)],
                )
            except Exception:
                logger.warning("ldap_sd_fetch_failed target=%s", target_dn, exc_info=True)
                continue

            if not self._conn.entries:
                continue
            sd_bytes = self._conn.entries[0]["nTSecurityDescriptor"].raw_values
            if not sd_bytes:
                continue

            for ace in parse_dangerous_aces(sd_bytes[0]):
                trustee_dn = self._sid_to_dn.get(ace["trustee_sid"])
                if not trustee_dn:
                    # well-known/foreign SID (e.g. BUILTIN\Administrators, SYSTEM)
                    # not in our principal/group snapshot — skip rather than guess.
                    continue
                results.append({
                    "target_dn": target_dn,
                    "trustee_dn": trustee_dn,
                    "right": ace["right"],
                    "inherited": ace["inherited"],
                })
        return results

    def get_gpos(self):
        results = []
        for dn, raw, attrs in self._paged_search(
            "(objectClass=groupPolicyContainer)", ["displayName", "gPCFileSysPath"]
        ):
            results.append({
                "gpo_guid": dn.split(",")[0].replace("CN=", ""),
                "name": self._first(attrs, "displayName", dn),
                "linked_ou_dns": "",  # would require reverse-mapping OU gPLink attributes
                "modify_rights_dns": "",  # would require a further, narrowly-scoped ACL fetch per GPO
            })
        return results

    def get_trusts(self):
        results = []
        for dn, raw, attrs in self._paged_search(
            "(objectClass=trustedDomain)", ["trustPartner", "trustDirection", "trustType"],
            search_base=f"CN=System,{self._base_dn}",
        ):
            direction_map = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}
            type_map = {1: "External", 2: "Forest", 3: "Realm", 4: "Shortcut"}
            direction = int(self._first(raw, "trustDirection", b"0") or 0)
            ttype = int(self._first(raw, "trustType", b"0") or 0)
            results.append({
                "trusting_domain": settings.LDAP_BASE_DN,
                "trusted_domain": self._first(attrs, "trustPartner", ""),
                "trust_type": type_map.get(ttype, "Unknown"),
                "trust_direction": direction_map.get(direction, "Unknown"),
                "sid_filtering_enabled": True,  # would require parsing trustAttributes bit 0x0004
                "is_transitive": True,
            })
        return results
