"""Audit rules.

Each rule is a function of the directory plus the privilege graph, returning
findings. They are grouped by object type because that is how an AD admin thinks:
accounts, then groups, then policy, then permissions.

Every rule states *why* it matters, because "unconstrained delegation is bad" is
not actionable for someone who has never exploited it.
"""

from __future__ import annotations

import re
import time

from adsaudit.graph import PrivilegeGraph, short_name
from adsaudit.models import Computer, Directory, Finding, Severity, User

__all__ = ["ALL_RULES", "run_rules"]

STALE_DAYS = 180
WEAK_ETYPES = {0, None, 1, 2, 3, 4}  # no RC4/AES-only enforcement
MAX_PRIVILEGED_MEMBERS = 5

_PASSWORD_IN_DESCRIPTION = re.compile(
    r"(pass(?:word|wd)?\s*[:=]\s*\S+|pwd\s*[:=]\s*\S+|credential\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def _days_since(epoch: float, now: float) -> float | None:
    if epoch <= 0:
        return None
    return (now - epoch) / 86400.0


# -- accounts -----------------------------------------------------------------


def kerberoastable(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if not user.enabled or user.is_machine or not user.spns:
            continue
        weak = user.etypes in WEAK_ETYPES
        findings.append(
            Finding(
                rule_id="ADS101",
                severity=Severity.HIGH if weak else Severity.MEDIUM,
                title="Kerberoastable account",
                description=(
                    f"{user.sam} has a service principal name, so any authenticated user "
                    "can request a service ticket for it and crack the encrypted material "
                    "offline. "
                    + ("No AES-only encryption is enforced, so RC4 tickets are available."
                       if weak else "AES is enforced, which is slower to crack but not safe.")
                ),
                subject=user.sam,
                evidence=f"spn={user.spns[0]} etypes={user.etypes}",
                remediation=(
                    "Use a managed service account (gMSA) with a 120-character random "
                    "password, and set msDS-SupportedEncryptionTypes to AES only."
                ),
                mitre="T1558.003",
            )
        )
    return findings


def asrep_roastable(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    return [
        Finding(
            rule_id="ADS102",
            severity=Severity.HIGH,
            title="AS-REP roastable account",
            description=(
                f"{user.sam} does not require Kerberos pre-authentication, so an "
                "unauthenticated attacker can request a ticket for it and crack it offline. "
                "No credentials are needed to start."
            ),
            subject=user.sam,
            evidence="userAccountControl contains DONT_REQ_PREAUTH",
            remediation="Clear 'Do not require Kerberos preauthentication' on the account.",
            mitre="T1558.004",
        )
        for user in directory.users.values()
        if user.enabled and user.dont_req_preauth and not user.is_machine
    ]


def password_never_expires(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if not user.enabled or user.is_machine or not user.pwd_never_expires:
            continue
        privileged = graph.is_privileged(user.sam)
        is_service = bool(user.spns)
        if not (privileged or is_service):
            continue
        findings.append(
            Finding(
                rule_id="ADS103",
                severity=Severity.HIGH if privileged else Severity.MEDIUM,
                title="Password never expires on a sensitive account",
                description=(
                    f"{user.sam} has a password that never expires"
                    + (" and holds privileged group membership" if privileged else
                       " and is a service account")
                    + ". An old credential is a permanent credential until someone notices."
                ),
                subject=user.sam,
                evidence="PasswordNeverExpires=True",
                remediation=(
                    "Move to a gMSA for service accounts; require rotation for human "
                    "privileged accounts, with a long random passphrase."
                ),
                mitre="T1078",
            )
        )
    return findings


def password_not_required(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    return [
        Finding(
            rule_id="ADS104",
            severity=Severity.HIGH,
            title="Account does not require a password",
            description=f"{user.sam} can be authenticated with an empty password.",
            subject=user.sam,
            evidence="PasswordNotRequired=True",
            remediation="Clear the flag and set a password, or disable the account.",
            mitre="T1078",
        )
        for user in directory.users.values()
        if user.enabled and user.pwd_notreqd and not user.is_machine
    ]


def stale_accounts(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if not user.enabled or user.is_machine:
            continue
        age = _days_since(user.last_logon, now)
        if age is None or age < STALE_DAYS:
            continue
        privileged = graph.is_privileged(user.sam)
        findings.append(
            Finding(
                rule_id="ADS105",
                severity=Severity.MEDIUM if privileged else Severity.LOW,
                title="Enabled account has not logged on recently",
                description=(
                    f"{user.sam} is enabled but has not logged on for {age:.0f} days"
                    + (" and is privileged" if privileged else "")
                    + ". Dormant accounts are rarely monitored and rarely rotated."
                ),
                subject=user.sam,
                evidence=f"last_logon={age:.0f}d ago",
                remediation=(
                    "Disable after confirming with the owner, then delete after "
                    "a retention period."
                ),
                mitre="T1078",
            )
        )
    return findings


def credentials_in_description(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if not user.description or not _PASSWORD_IN_DESCRIPTION.search(user.description):
            continue
        findings.append(
            Finding(
                rule_id="ADS106",
                severity=Severity.CRITICAL,
                title="Credentials in the account description",
                description=(
                    f"The description field of {user.sam} appears to contain a password. "
                    "Any authenticated user can read it, so this is a plaintext credential "
                    "in a directory everyone can query."
                ),
                subject=user.sam,
                evidence="description matches a password pattern",
                remediation="Remove the text and rotate the credential immediately.",
                mitre="T1552.001",
            )
        )
    return findings


def sid_history(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if not user.sid_history:
            continue
        findings.append(
            Finding(
                rule_id="ADS107",
                severity=Severity.HIGH,
                title="SID history present",
                description=(
                    f"{user.sam} carries SID history. This is normal after a domain "
                    "migration and a red flag otherwise: it is a standard persistence "
                    "mechanism for keeping access after an account is removed."
                ),
                subject=user.sam,
                evidence="sIDHistory is populated",
                remediation="Confirm the migration record, then clear the attribute.",
                mitre="T1134.005",
            )
        )
    return findings


def unconstrained_delegation(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []

    for computer in directory.computers.values():
        if not computer.trusted_for_delegation:
            continue
        findings.append(
            Finding(
                rule_id="ADS108",
                severity=Severity.CRITICAL,
                title="Unconstrained delegation on a computer",
                description=(
                    f"{computer.sam} is trusted for unconstrained delegation. Any "
                    "authenticated user who touches it leaves a reusable ticket behind, "
                    "which can be replayed to impersonate them anywhere in the domain — "
                    "including a Domain Admin."
                ),
                subject=computer.sam,
                evidence="TRUSTED_FOR_DELEGATION set",
                remediation=(
                    "Remove the flag, add the account to 'Protected Users', and enable "
                    "'Account is sensitive and cannot be delegated' on privileged users."
                ),
                mitre="T1558.001",
            )
        )

    for user in directory.users.values():
        if not user.trusted_for_delegation:
            continue
        findings.append(
            Finding(
                rule_id="ADS108",
                severity=Severity.HIGH,
                title="Unconstrained delegation on a user account",
                description=(
                    f"{user.sam} is trusted for unconstrained delegation, which is "
                    "almost never intentional on a user object."
                ),
                subject=user.sam,
                evidence="TRUSTED_FOR_DELEGATION set",
                remediation="Remove the flag unless there is a documented reason.",
                mitre="T1558.001",
            )
        )
    return findings


def disabled_but_privileged(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if user.enabled:
            continue
        path = graph.path_to_privileged(user.sam)
        if not path:
            continue
        findings.append(
            Finding(
                rule_id="ADS109",
                severity=Severity.LOW,
                title="Disabled account still holds privileged membership",
                description=(
                    f"{user.sam} is disabled but remains a member of {' → '.join(path)}. "
                    "Re-enabling it restores administrative access instantly."
                ),
                subject=user.sam,
                evidence=" → ".join(path),
                remediation="Remove the group membership; disabled is not removed.",
                mitre="T1078",
            )
        )
    return findings


# -- groups -------------------------------------------------------------------


def oversized_privileged_group(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for name in sorted(graph.privileged_groups):
        group = directory.group(name)
        if group is None:
            continue
        members = graph.effective_members(name)
        if len(members) <= MAX_PRIVILEGED_MEMBERS:
            continue
        findings.append(
            Finding(
                rule_id="ADS201",
                severity=Severity.HIGH,
                title="Privileged group is oversized",
                description=(
                    f"{group.sam} has {len(members)} effective members "
                    f"(threshold {MAX_PRIVILEGED_MEMBERS}). Large admin groups make "
                    "every one of those accounts a path to domain compromise."
                ),
                subject=group.sam,
                evidence=", ".join(sorted(members)[:10]) + (" …" if len(members) > 10 else ""),
                remediation="Reduce to a small named set, and use tiered admin accounts.",
                mitre="T1078.002",
            )
        )
    return findings


def nested_privileged_groups(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for group, target, path in graph.nested_groups():
        if group in graph.privileged_groups:
            continue
        findings.append(
            Finding(
                rule_id="ADS202",
                severity=Severity.HIGH,
                title="Group is nested into a privileged group",
                description=(
                    f"{group} reaches {target} through nesting: {' → '.join(path)}. "
                    "Whoever manages the nested group can grant domain admin without "
                    "ever touching a privileged group."
                ),
                subject=group,
                evidence=" → ".join(path),
                remediation=(
                    "Remove the nesting, or treat the nested group with the same "
                    "controls as the privileged group it reaches."
                ),
                mitre="T1078.002",
            )
        )
    return findings


def orphaned_admin_count(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    findings: list[Finding] = []
    for user in directory.users.values():
        if user.admin_count <= 0 or graph.is_privileged(user.sam):
            continue
        findings.append(
            Finding(
                rule_id="ADS203",
                severity=Severity.LOW,
                title="AdminCount set but no privileged membership",
                description=(
                    f"{user.sam} has AdminCount=1 but is not in a protected group. This "
                    "usually means it was removed from one, and the leftover ACL "
                    "protection can still grant it unexpected rights."
                ),
                subject=user.sam,
                evidence="adminCount=1",
                remediation=(
                    "Clear AdminCount and review the object's ACL for inherited "
                    "deny entries."
                ),
                mitre="T1222",
            )
        )
    return findings


# -- policy -------------------------------------------------------------------


def weak_lockout(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    threshold = directory.policy.lockout_threshold
    if threshold == 0:
        return [
            Finding(
                rule_id="ADS301",
                severity=Severity.HIGH,
                title="No account lockout policy",
                description=(
                    "The domain does not lock accounts after failed attempts, so password "
                    "spraying can run indefinitely without triggering a lockout."
                ),
                subject=directory.domain or "domain policy",
                evidence="lockoutThreshold=0",
                remediation="Set a lockout threshold of 10 or fewer with a 15+ minute duration.",
                mitre="T1110.003",
            )
        ]
    if threshold > 10:
        return [
            Finding(
                rule_id="ADS301",
                severity=Severity.MEDIUM,
                title="Lockout threshold is high",
                description=f"Accounts lock only after {threshold} failed attempts.",
                subject=directory.domain or "domain policy",
                evidence=f"lockoutThreshold={threshold}",
                remediation="Lower to 10 or fewer.",
                mitre="T1110.003",
            )
        ]
    return []


def weak_password_policy(
    directory: Directory, graph: PrivilegeGraph, now: float
) -> list[Finding]:
    length = directory.policy.min_pwd_length
    if length == 0 or length >= 12:
        return []
    return [
        Finding(
            rule_id="ADS302",
            severity=Severity.MEDIUM if length >= 8 else Severity.HIGH,
            title="Minimum password length is weak",
            description=(
                f"The domain requires only {length} characters. Short passwords fall to "
                "offline cracking in hours regardless of complexity rules."
            ),
            subject=directory.domain or "domain policy",
            evidence=f"minPwdLength={length}",
            remediation="Require 14+ characters, or deploy a banned-password list.",
            mitre="T1110.002",
        )
    ]


# -- permissions --------------------------------------------------------------

_DCSYNC_RIGHTS = {"ds-replication-get-changes-all", "replicating directory changes all"}
_DANGEROUS_RIGHTS = {
    "genericall",
    "generic all",
    "writedacl",
    "writeowner",
    "write owner",
    "forcechangepassword",
    "extendedright",
}


def dangerous_aces(directory: Directory, graph: PrivilegeGraph, now: float) -> list[Finding]:
    findings: list[Finding] = []
    for ace in directory.aces:
        right = ace.right.strip().lower()
        trustee = short_name(ace.trustee)

        if right in _DCSYNC_RIGHTS:
            privileged_trustee = graph.is_privileged(trustee) or trustee in (
                "domain controllers",
                "enterprise domain controllers",
            )
            if privileged_trustee:
                continue
            findings.append(
                Finding(
                    rule_id="ADS401",
                    severity=Severity.CRITICAL,
                    title="DCSync rights granted to a non-privileged principal",
                    description=(
                        f"{ace.trustee} can replicate directory changes on {ace.target}. "
                        "That is enough to request password hashes for every account in the "
                        "domain, including krbtgt."
                    ),
                    subject=ace.trustee,
                    evidence=f"{ace.right} on {ace.target}",
                    remediation="Remove the ACE; only domain controllers need replication rights.",
                    mitre="T1003.006",
                )
            )
            continue

        if right in _DANGEROUS_RIGHTS and graph.is_privileged(short_name(ace.target)):
            if graph.is_privileged(trustee):
                continue
            findings.append(
                Finding(
                    rule_id="ADS402",
                    severity=Severity.HIGH,
                    title="Dangerous permission on a privileged object",
                    description=(
                        f"{ace.trustee} holds {ace.right} on {ace.target}, which is a "
                        "privileged object. That is a direct path to taking it over."
                    ),
                    subject=ace.trustee,
                    evidence=f"{ace.right} on {ace.target}",
                    remediation="Remove the ACE or scope it to a specific, audited use.",
                    mitre="T1222.001",
                )
            )
    return findings


ALL_RULES = (
    kerberoastable,
    asrep_roastable,
    password_never_expires,
    password_not_required,
    stale_accounts,
    credentials_in_description,
    sid_history,
    unconstrained_delegation,
    disabled_but_privileged,
    oversized_privileged_group,
    nested_privileged_groups,
    orphaned_admin_count,
    weak_lockout,
    weak_password_policy,
    dangerous_aces,
)


def run_rules(
    directory: Directory, graph: PrivilegeGraph, *, now: float | None = None
) -> list[Finding]:
    """Run every rule and return findings sorted by severity."""
    stamp = now if now is not None else time.time()
    findings: list[Finding] = []
    for rule in ALL_RULES:
        findings.extend(rule(directory, graph, stamp))
    return sorted(findings, key=lambda f: f.sort_key())


def _unused(_: User | Computer) -> None:  # pragma: no cover - keeps imports honest
    return None
