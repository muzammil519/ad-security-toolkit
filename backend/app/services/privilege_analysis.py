"""
Phase 3: Privilege Analysis.

For every finding produced here we always state:
  WHO has WHAT privilege ON WHICH object, WHY it's risky, and the
  RECOMMENDED remediation — enforced by the Finding schema itself
  (risk_explanation / business_impact / recommendation are required fields).

This module never modifies AD objects; it only reads the current snapshot
(already collected by app.services.enumeration) and writes Finding rows via
the findings engine.
"""
import datetime as dt
from sqlalchemy.orm import Session

from app.models.ad_objects import ADPrincipal, ADGroup, ACLEntry, Domain
from app.models.findings import Severity, Category
from app.services.graph import DomainGraph, DANGEROUS_RIGHTS
from app.services.findings_engine import upsert_finding

STALE_DAYS = 180


def _path_to_string(path):
    """Render an edge-chain from DomainGraph as a human-readable path string."""
    if not path:
        return ""
    segments = [path[0][0]]
    for (_frm, to, label) in path:
        segments.append(f"--[{label}]--> {to}")
    return " ".join(segments)


def run_privilege_analysis(db: Session):
    """Returns a summary dict of findings produced, grouped by category."""
    graph = DomainGraph(db)
    principals = {p.distinguished_name: p for p in db.query(ADPrincipal).all()}
    groups = {g.distinguished_name: g for g in db.query(ADGroup).all()}
    domain = db.query(Domain).first()
    now = dt.datetime.utcnow()
    counts = {"privilege": 0, "acl": 0, "delegation": 0, "kerberos": 0, "stale": 0, "password_policy": 0}

    # ---------- 1. Effective (including nested) privileged membership ----------
    for dn, p in principals.items():
        if not p.enabled:
            continue
        paths = graph.is_effectively_privileged(dn)
        for path in paths:
            # depth 1 = direct membership in a privileged group (expected/lower risk unless unusual account type)
            depth = len(path)
            target_group_dn = path[-1][1]
            group = groups.get(target_group_dn)
            group_name = group.sam_account_name if group else target_group_dn

            if depth == 1:
                # direct membership — only flag if it's an unexpected account type in a Tier-0 group
                if p.is_service_account:
                    upsert_finding(
                        db, rule_id="SVC_IN_PRIVILEGED_GROUP", title=f"Service account is a direct member of {group_name}",
                        severity=Severity.CRITICAL, category=Category.PRIVILEGE,
                        affected_object_dn=dn, affected_object_name=p.sam_account_name,
                        evidence=f"{p.sam_account_name} is a direct member of {group_name}.",
                        risk_explanation="Service accounts often have weak/static passwords, run with "
                                         "non-interactive logon, and are rarely monitored for interactive-style "
                                         "abuse, making them a high-value target once compromised.",
                        business_impact="Compromise of this service account yields immediate Domain Admin-equivalent "
                                         "control of the domain.",
                        recommendation="Remove the service account from the privileged group; use a dedicated, "
                                        "tightly-scoped gMSA with only the rights the service actually needs.",
                    )
                    counts["privilege"] += 1
            else:
                # nested/indirect path into a privileged group — always worth surfacing
                upsert_finding(
                    db, rule_id="NESTED_PRIVILEGE_PATH", title=f"Indirect privileged access to {group_name} via nested group membership",
                    severity=Severity.HIGH, category=Category.PRIVILEGE,
                    affected_object_dn=dn, affected_object_name=p.sam_account_name,
                    evidence=f"Path: {_path_to_string(path)}",
                    risk_explanation="Nested group membership grants effective privileged access that is easy to "
                                      "miss during routine reviews of the privileged group's direct member list.",
                    business_impact="An account that appears low-privilege on inspection actually holds "
                                     f"{group_name}-equivalent rights.",
                    recommendation="Review whether this nesting is intentional. If not required, remove the "
                                    "intermediate group's membership in the privileged group, or remove the "
                                    "user from the intermediate group.",
                )
                counts["privilege"] += 1

    # ---------- 2. Dangerous ACLs, especially those reaching privileged objects ----------
    privileged_targets = set(graph.privileged_group_dns)
    for acl in db.query(ACLEntry).filter(ACLEntry.right.in_(DANGEROUS_RIGHTS)).all():
        trustee = principals.get(acl.trustee_dn) or groups.get(acl.trustee_dn)
        target = principals.get(acl.target_dn) or groups.get(acl.target_dn)
        trustee_name = getattr(trustee, "sam_account_name", acl.trustee_dn)
        target_name = getattr(target, "sam_account_name", acl.target_dn)

        target_is_privileged = acl.target_dn in privileged_targets
        # does the trustee itself, or anything that can control the trustee, reach a privileged group?
        severity = Severity.CRITICAL if target_is_privileged else Severity.HIGH

        upsert_finding(
            db, rule_id=f"ACL_{acl.right.upper()}", title=f"{acl.right} right over {target_name}",
            severity=severity, category=Category.ACL,
            affected_object_dn=acl.target_dn, affected_object_name=target_name,
            evidence=f"{trustee_name} holds '{acl.right}' on {target_name}"
                     + (" (a Tier-0 privileged group)." if target_is_privileged else "."),
            risk_explanation=f"'{acl.right}' allows {trustee_name} to directly or indirectly take control of "
                              f"{target_name}" + (", which is itself a privileged group." if target_is_privileged
                                                    else ", which may lead to further privilege escalation."),
            business_impact="Grants a path to modify group membership, reset passwords, or alter permissions "
                             "outside of normal privileged-access workflows.",
            recommendation=f"Remove the '{acl.right}' ACE for {trustee_name} on {target_name} unless there is a "
                            "documented delegation requirement; if required, scope it as narrowly as possible.",
        )
        counts["acl"] += 1

    # ---------- 3. Delegation risks ----------
    for dn, p in principals.items():
        if not p.enabled:
            continue
        if p.trusted_for_delegation:
            is_privileged = bool(graph.is_effectively_privileged(dn))
            upsert_finding(
                db, rule_id="UNCONSTRAINED_DELEGATION", title="Account trusted for unconstrained delegation",
                severity=Severity.CRITICAL if is_privileged else Severity.HIGH, category=Category.DELEGATION,
                affected_object_dn=dn, affected_object_name=p.sam_account_name,
                evidence=f"{p.sam_account_name} has the TRUSTED_FOR_DELEGATION flag set"
                         + (" and holds privileged group membership." if is_privileged else "."),
                risk_explanation="Unconstrained delegation lets this account cache and reuse the Kerberos TGTs of "
                                  "any user who authenticates to it, enabling full impersonation of those users — "
                                  "including domain admins if one ever connects.",
                business_impact="A compromise of this host/account can lead directly to full domain compromise.",
                recommendation="Switch to constrained delegation (or resource-based constrained delegation) scoped "
                                "to only the specific services required.",
            )
            counts["delegation"] += 1

    # ---------- 4. Kerberos risks: Kerberoasting / AS-REP roasting ----------
    for dn, p in principals.items():
        if not p.enabled:
            continue
        if p.spns:
            is_privileged = bool(graph.is_effectively_privileged(dn))
            upsert_finding(
                db, rule_id="KERBEROASTABLE_SPN", title="Account with registered SPN is Kerberoastable",
                severity=Severity.CRITICAL if is_privileged else Severity.MEDIUM, category=Category.KERBEROS,
                affected_object_dn=dn, affected_object_name=p.sam_account_name,
                evidence=f"{p.sam_account_name} has SPN(s): {p.spns}"
                         + (" and holds privileged access." if is_privileged else "."),
                risk_explanation="Any authenticated domain user can request a Kerberos service ticket for this SPN "
                                  "and attempt offline cracking of the account's password from the ticket.",
                business_impact="A weak password on this account can be recovered offline without triggering "
                                 "lockout, especially damaging if the account is privileged.",
                recommendation="Use a long, randomly-generated password (or migrate to a gMSA), and remove the "
                                "account from privileged groups if the SPN is not strictly required there.",
            )
            counts["kerberos"] += 1

        if p.does_not_require_preauth:
            upsert_finding(
                db, rule_id="ASREP_ROASTABLE", title="Account does not require Kerberos pre-authentication",
                severity=Severity.MEDIUM, category=Category.KERBEROS,
                affected_object_dn=dn, affected_object_name=p.sam_account_name,
                evidence=f"{p.sam_account_name} has 'Do not require Kerberos preauthentication' enabled.",
                risk_explanation="An attacker can request an AS-REP for this account without knowing its password "
                                  "and attempt offline cracking of the returned ticket.",
                business_impact="A weak password on this account can be recovered offline.",
                recommendation="Disable the 'Do not require Kerberos preauthentication' setting unless there is a "
                                "specific, documented compatibility requirement.",
            )
            counts["kerberos"] += 1

    # ---------- 5. Stale / dormant privileged & regular accounts ----------
    for dn, p in principals.items():
        if not p.enabled:
            continue
        is_stale = (p.last_logon_at is None) or ((now - p.last_logon_at).days > STALE_DAYS)
        if is_stale:
            is_privileged = bool(graph.is_effectively_privileged(dn))
            upsert_finding(
                db, rule_id="STALE_ACCOUNT", title="Enabled account has not authenticated recently",
                severity=Severity.HIGH if is_privileged else Severity.LOW, category=Category.STALE_ACCOUNT,
                affected_object_dn=dn, affected_object_name=p.sam_account_name,
                evidence=f"Last logon: {p.last_logon_at.isoformat() if p.last_logon_at else 'never recorded'}"
                         + (" — account holds privileged group membership." if is_privileged else "."),
                risk_explanation="Dormant enabled accounts expand the attack surface unnecessarily and are "
                                  "frequently overlooked in access reviews.",
                business_impact="An attacker who compromises credentials for this account is unlikely to be "
                                 "detected quickly, since no legitimate activity is expected from it.",
                recommendation="Disable the account if it is no longer in use, or document why it must remain "
                                "enabled despite inactivity.",
            )
            counts["stale"] += 1

    # ---------- 6. Password / account policy ----------
    if domain:
        if domain.min_password_length is not None and domain.min_password_length < 8:
            upsert_finding(
                db, rule_id="WEAK_MIN_PASSWORD_LENGTH", title="Domain minimum password length below 8 characters",
                severity=Severity.HIGH, category=Category.PASSWORD_POLICY,
                affected_object_dn=domain.name, affected_object_name=domain.name,
                evidence=f"Minimum password length is configured to {domain.min_password_length}.",
                risk_explanation="Short minimum length policies make offline and online password guessing "
                                  "significantly more feasible across the whole domain.",
                business_impact="Weak passwords domain-wide increase the likelihood of successful credential "
                                 "compromise via guessing, spraying, or cracking captured hashes.",
                recommendation="Raise the minimum password length to at least 14 characters, and prefer a "
                                "passphrase-based policy with MFA over complexity rules alone.",
            )
            counts["password_policy"] += 1

        if not domain.lockout_threshold:
            upsert_finding(
                db, rule_id="NO_LOCKOUT_POLICY", title="Account lockout policy is not enforced",
                severity=Severity.HIGH, category=Category.PASSWORD_POLICY,
                affected_object_dn=domain.name, affected_object_name=domain.name,
                evidence="Lockout threshold is configured to 0 (disabled).",
                risk_explanation="Without a lockout threshold, an attacker can attempt unlimited authentication "
                                  "attempts against domain accounts, enabling online password guessing/spraying.",
                business_impact="Significantly increases the likelihood of a successful password-guessing attack "
                                 "going undetected.",
                recommendation="Configure an account lockout threshold (commonly 5-10 attempts) with a reasonable "
                                "lockout duration, balanced with monitoring for lockout-based DoS abuse.",
            )
            counts["password_policy"] += 1

        for dn, p in principals.items():
            if p.enabled and p.password_never_expires and not p.is_service_account:
                upsert_finding(
                    db, rule_id="PASSWORD_NEVER_EXPIRES", title="User account configured with non-expiring password",
                    severity=Severity.MEDIUM, category=Category.PASSWORD_POLICY,
                    affected_object_dn=dn, affected_object_name=p.sam_account_name,
                    evidence=f"{p.sam_account_name} has PASSWORD_NEVER_EXPIRES set.",
                    risk_explanation="A compromised or weak password on this account has no forced rotation, "
                                      "extending the window an attacker can make use of it.",
                    business_impact="Increases exposure time for any credential compromise on this account.",
                    recommendation="Remove the non-expiring flag and enforce the standard domain password policy, "
                                    "or migrate to a managed service account if this is not an interactive user.",
                )
                counts["password_policy"] += 1

    db.commit()
    return counts
