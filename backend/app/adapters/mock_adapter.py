"""
Deterministic mock AD dataset generator.

Produces a plausible mid-size domain (~150 users, ~40 computers, nested
groups, a handful of service accounts, and a set of intentionally-planted
misconfigurations) so every downstream module — enumeration, privilege
analysis, attack-path graph, findings engine, scoring, reporting — has
realistic data to operate on without needing a real AD lab.

Seeded (random.seed) so results are stable across runs.
"""
import random
import datetime as dt
from faker import Faker

from app.adapters.base import ADSourceAdapter

fake = Faker()
Faker.seed(1337)
random.seed(1337)

DOMAIN = "corp.local"
NETBIOS = "CORP"


def _dn_user(sam):
    return f"CN={sam},OU=Users,DC=corp,DC=local"


def _dn_computer(name):
    return f"CN={name},OU=Computers,DC=corp,DC=local"


def _dn_group(name):
    return f"CN={name},CN=Users,DC=corp,DC=local"


PRIVILEGED_GROUPS = [
    "Domain Admins", "Enterprise Admins", "Schema Admins",
    "Administrators", "Account Operators", "Backup Operators", "DnsAdmins",
]

DEPT_GROUPS = ["Finance", "HR", "Engineering", "Sales", "IT-Support", "Helpdesk"]


class MockADAdapter(ADSourceAdapter):

    def __init__(self):
        self._principals = None
        self._groups = None
        self._memberships = None
        self._acls = None
        self._build()

    # ---------- internal generation ----------

    def _build(self):
        principals = []
        now = dt.datetime.utcnow()

        # --- regular users ---
        for i in range(140):
            sam = fake.unique.user_name()
            dn = _dn_user(sam)
            created = now - dt.timedelta(days=random.randint(30, 2000))
            stale = random.random() < 0.12
            last_logon = None if random.random() < 0.05 else now - dt.timedelta(
                days=random.randint(200, 900) if stale else random.randint(0, 60)
            )
            principals.append(dict(
                distinguished_name=dn, object_type="user", sam_account_name=sam,
                ou_dn="OU=Users,DC=corp,DC=local",
                enabled=random.random() > 0.06,
                is_service_account=False,
                password_never_expires=random.random() < 0.08,
                password_not_required=random.random() < 0.01,
                smartcard_required=False,
                trusted_for_delegation=False,
                trusted_to_auth_for_delegation=False,
                does_not_require_preauth=random.random() < 0.02,
                spns="",
                last_logon_at=last_logon,
                password_last_set_at=now - dt.timedelta(days=random.randint(1, 800)),
                created_at=created,
                admin_count=False,
            ))

        # --- helpdesk / IT users (will be given risky ACLs later) ---
        helpdesk_users = []
        for name in ["j.martins", "s.oduya", "t.kowalski"]:
            dn = _dn_user(name)
            principals.append(dict(
                distinguished_name=dn, object_type="user", sam_account_name=name,
                ou_dn="OU=Users,DC=corp,DC=local", enabled=True, is_service_account=False,
                password_never_expires=False, password_not_required=False,
                smartcard_required=False, trusted_for_delegation=False,
                trusted_to_auth_for_delegation=False, does_not_require_preauth=False,
                spns="", last_logon_at=now - dt.timedelta(days=2),
                password_last_set_at=now - dt.timedelta(days=90), created_at=now - dt.timedelta(days=900),
                admin_count=False,
            ))
            helpdesk_users.append(dn)

        # --- domain admins (small, as it should be — plus one bad one) ---
        da_users = []
        for name in ["a.reyes", "svc-legacy-admin"]:
            dn = _dn_user(name)
            is_svc = name.startswith("svc")
            principals.append(dict(
                distinguished_name=dn, object_type="service_account" if is_svc else "user",
                sam_account_name=name, ou_dn="OU=Users,DC=corp,DC=local",
                enabled=True, is_service_account=is_svc,
                password_never_expires=is_svc,  # classic service-account misconfig
                password_not_required=False,
                smartcard_required=False,
                trusted_for_delegation=is_svc,   # unconstrained delegation on a privileged svc acct
                trusted_to_auth_for_delegation=False,
                does_not_require_preauth=False,
                spns="MSSQLSvc/sql01.corp.local:1433" if is_svc else "",
                last_logon_at=now - dt.timedelta(days=1 if not is_svc else 400),
                password_last_set_at=now - dt.timedelta(days=30 if not is_svc else 1500),
                created_at=now - dt.timedelta(days=1200), admin_count=True,
            ))
            da_users.append(dn)

        # --- service accounts (kerberoastable, some over-privileged) ---
        svc_accounts = []
        for name in ["svc-backup", "svc-sql-reporting", "svc-web-app"]:
            dn = _dn_user(name)
            principals.append(dict(
                distinguished_name=dn, object_type="service_account", sam_account_name=name,
                ou_dn="OU=ServiceAccounts,DC=corp,DC=local", enabled=True, is_service_account=True,
                password_never_expires=True,
                password_not_required=False, smartcard_required=False,
                trusted_for_delegation=False, trusted_to_auth_for_delegation=(name == "svc-web-app"),
                does_not_require_preauth=False,
                spns=f"HTTP/{name}.corp.local" if name == "svc-web-app" else f"MSSQLSvc/{name}.corp.local:1433",
                last_logon_at=now - dt.timedelta(days=random.randint(1, 40)),
                password_last_set_at=now - dt.timedelta(days=random.randint(400, 1800)),
                created_at=now - dt.timedelta(days=1500), admin_count=False,
            ))
            svc_accounts.append(dn)

        # --- computers ---
        computers = []
        dcs = []
        for i in range(2):
            name = f"DC{i+1:02d}"
            dn = _dn_computer(name)
            principals.append(dict(
                distinguished_name=dn, object_type="computer", sam_account_name=name + "$",
                ou_dn="OU=Domain Controllers,DC=corp,DC=local", enabled=True, is_service_account=False,
                password_never_expires=False, password_not_required=False, smartcard_required=False,
                trusted_for_delegation=True, trusted_to_auth_for_delegation=False,
                does_not_require_preauth=False, spns="",
                last_logon_at=now, password_last_set_at=now - dt.timedelta(days=30),
                created_at=now - dt.timedelta(days=2000), admin_count=False,
            ))
            dcs.append(dn)
            computers.append(dn)

        for i in range(38):
            name = f"WKS-{1000+i}"
            dn = _dn_computer(name)
            stale = random.random() < 0.15
            principals.append(dict(
                distinguished_name=dn, object_type="computer", sam_account_name=name + "$",
                ou_dn="OU=Computers,DC=corp,DC=local",
                enabled=random.random() > 0.04, is_service_account=False,
                password_never_expires=False, password_not_required=False, smartcard_required=False,
                trusted_for_delegation=False, trusted_to_auth_for_delegation=False,
                does_not_require_preauth=False, spns="",
                last_logon_at=now - dt.timedelta(days=random.randint(200, 700) if stale else random.randint(0, 30)),
                password_last_set_at=now - dt.timedelta(days=random.randint(1, 200)),
                created_at=now - dt.timedelta(days=random.randint(100, 1800)), admin_count=False,
            ))
            computers.append(dn)

        self._principals = principals

        # --- groups ---
        groups = []
        for g in PRIVILEGED_GROUPS:
            groups.append(dict(
                distinguished_name=_dn_group(g), sam_account_name=g,
                ou_dn=None, scope="DomainLocal" if g != "Domain Admins" else "Global",
                is_privileged_builtin=True, description=f"Built-in privileged group: {g}",
            ))
        for g in DEPT_GROUPS:
            groups.append(dict(
                distinguished_name=_dn_group(g), sam_account_name=g,
                ou_dn=None, scope="Global", is_privileged_builtin=False,
                description=f"Department group: {g}",
            ))
        # a "helper" group that will be nested into Account Operators (privilege escalation path)
        groups.append(dict(
            distinguished_name=_dn_group("IT-Support-Escalation"), sam_account_name="IT-Support-Escalation",
            ou_dn=None, scope="Global", is_privileged_builtin=False,
            description="Nested support group with elevated troubleshooting rights",
        ))
        self._groups = groups

        # --- memberships ---
        memberships = []
        memberships.append({"member_dn": da_users[0], "group_dn": _dn_group("Domain Admins")})
        memberships.append({"member_dn": da_users[1], "group_dn": _dn_group("Domain Admins")})  # svc acct in DA!
        memberships.append({"member_dn": svc_accounts[0], "group_dn": _dn_group("Backup Operators")})

        # nested privilege escalation path:
        # helpdesk users -> IT-Support-Escalation -> Account Operators (privileged)
        for u in helpdesk_users:
            memberships.append({"member_dn": u, "group_dn": _dn_group("IT-Support-Escalation")})
        memberships.append({
            "member_dn": _dn_group("IT-Support-Escalation"), "group_dn": _dn_group("Account Operators")
        })

        # department assignment for regular users (round robin)
        regular_users = [p["distinguished_name"] for p in principals if p["object_type"] == "user"
                          and p["distinguished_name"] not in da_users and p["distinguished_name"] not in helpdesk_users]
        for idx, dn in enumerate(regular_users):
            dept = DEPT_GROUPS[idx % len(DEPT_GROUPS)]
            memberships.append({"member_dn": dn, "group_dn": _dn_group(dept)})

        self._memberships = memberships

        # --- ACLs (dangerous rights only) ---
        acls = []
        # helpdesk users granted GenericAll over a dept group they shouldn't control (indirect path)
        acls.append({"target_dn": _dn_group("IT-Support-Escalation"), "trustee_dn": helpdesk_users[0],
                      "right": "GenericAll", "inherited": False})
        # a regular user with ForceChangePassword over another (misconfigured delegation)
        acls.append({"target_dn": da_users[0], "trustee_dn": regular_users[7],
                      "right": "ForceChangePassword", "inherited": False})
        # a dept group with WriteDacl on Domain Admins (severe/critical)
        acls.append({"target_dn": _dn_group("Domain Admins"), "trustee_dn": _dn_group("IT-Support"),
                      "right": "WriteDacl", "inherited": False})
        self._acls = acls

        self._helpdesk_users = helpdesk_users
        self._da_users = da_users
        self._svc_accounts = svc_accounts
        self._dcs = dcs

    # ---------- adapter interface ----------

    def get_domain_info(self):
        return dict(
            name=DOMAIN, netbios_name=NETBIOS, domain_sid="S-1-5-21-111111111-222222222-333333333",
            functional_level="Windows Server 2016",
            min_password_length=7, password_complexity_enabled=True,
            max_password_age_days=90, password_history_count=5,
            lockout_threshold=0,  # 0 = no lockout policy -> risky, intentional
            lockout_duration_minutes=30,
        )

    def get_organizational_units(self):
        return [
            {"distinguished_name": "OU=Users,DC=corp,DC=local", "name": "Users", "parent_dn": None, "gplink_count": 1},
            {"distinguished_name": "OU=Computers,DC=corp,DC=local", "name": "Computers", "parent_dn": None, "gplink_count": 1},
            {"distinguished_name": "OU=ServiceAccounts,DC=corp,DC=local", "name": "ServiceAccounts", "parent_dn": None, "gplink_count": 0},
            {"distinguished_name": "OU=Domain Controllers,DC=corp,DC=local", "name": "Domain Controllers", "parent_dn": None, "gplink_count": 2},
        ]

    def get_principals(self):
        return self._principals

    def get_groups(self):
        return self._groups

    def get_group_memberships(self):
        return self._memberships

    def get_acl_entries(self):
        return self._acls

    def get_gpos(self):
        return [
            {"gpo_guid": "{111}", "name": "Default Domain Policy",
             "linked_ou_dns": "DC=corp,DC=local", "modify_rights_dns": _dn_group("Domain Admins")},
            {"gpo_guid": "{222}", "name": "Workstation Hardening",
             "linked_ou_dns": "OU=Computers,DC=corp,DC=local",
             "modify_rights_dns": f"{_dn_group('Domain Admins')},{_dn_group('IT-Support')}"},  # over-broad rights
        ]

    def get_trusts(self):
        return [
            {"trusting_domain": DOMAIN, "trusted_domain": "partner.external",
             "trust_type": "External", "trust_direction": "Bidirectional",
             "sid_filtering_enabled": False, "is_transitive": False},  # risky: SID filtering disabled
        ]
