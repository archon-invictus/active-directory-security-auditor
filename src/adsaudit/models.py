"""Directory model.

Everything here mirrors what an export actually contains, not what a live LDAP
query could tell you. That distinction keeps the auditor honest: if a field is
missing from the export, the rule that needs it says so instead of guessing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

__all__ = [
    "Ace",
    "Computer",
    "Directory",
    "Finding",
    "Group",
    "Policy",
    "Severity",
    "User",
]

# Well-known privileged groups. Membership is what the graph is anchored on.
PRIVILEGED_GROUPS: frozenset[str] = frozenset(
    {
        "domain admins",
        "enterprise admins",
        "schema admins",
        "administrators",
        "account operators",
        "backup operators",
        "server operators",
        "print operators",
        "domain controllers",
        "replicator",
        "group policy creator owners",
    }
)


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: object) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(max(0, min(4, value)))
        text = str(value).strip().upper()
        try:
            return cls[text]
        except KeyError:
            return cls.MEDIUM


@dataclass
class User:
    sam: str
    name: str = ""
    enabled: bool = True
    pwd_last_set: float = 0.0
    last_logon: float = 0.0
    pwd_never_expires: bool = False
    pwd_notreqd: bool = False
    dont_req_preauth: bool = False
    admin_count: int = 0
    spns: list[str] = field(default_factory=list)
    description: str = ""
    member_of: list[str] = field(default_factory=list)
    sid_history: bool = False
    trusted_for_delegation: bool = False
    allowed_to_delegate_to: list[str] = field(default_factory=list)
    etypes: int | None = None

    @property
    def is_machine(self) -> bool:
        return self.sam.endswith("$")


@dataclass
class Group:
    sam: str
    name: str = ""
    members: list[str] = field(default_factory=list)
    member_of: list[str] = field(default_factory=list)
    admin_count: int = 0
    description: str = ""


@dataclass
class Computer:
    sam: str
    name: str = ""
    enabled: bool = True
    last_logon: float = 0.0
    trusted_for_delegation: bool = False
    allowed_to_delegate_to: list[str] = field(default_factory=list)
    operating_system: str = ""
    member_of: list[str] = field(default_factory=list)


@dataclass
class Policy:
    """Domain password and lockout policy."""

    min_pwd_length: int = 0
    lockout_threshold: int = 0
    lockout_duration_minutes: int = 0
    max_pwd_age_days: int = 0


@dataclass(frozen=True)
class Ace:
    """One access-control entry on a directory object."""

    target: str
    trustee: str
    right: str


@dataclass
class Directory:
    """The whole exported directory, in memory."""

    users: dict[str, User] = field(default_factory=dict)
    groups: dict[str, Group] = field(default_factory=dict)
    computers: dict[str, Computer] = field(default_factory=dict)
    policy: Policy = field(default_factory=Policy)
    aces: list[Ace] = field(default_factory=list)
    domain: str = ""

    def add_user(self, user: User) -> None:
        self.users[user.sam.lower()] = user

    def add_group(self, group: Group) -> None:
        self.groups[group.sam.lower()] = group

    def add_computer(self, computer: Computer) -> None:
        self.computers[computer.sam.lower()] = computer

    def group(self, name: str) -> Group | None:
        return self.groups.get(_short(name).lower())

    def principal_names(self) -> list[str]:
        return sorted(
            [*self.users, *self.groups, *self.computers]
        )


def _short(name: str) -> str:
    """'CN=Domain Admins,CN=Users,DC=x' → 'Domain Admins'."""
    text = name.strip()
    if text.upper().startswith("CN="):
        return text.split(",", 1)[0][3:]
    return text


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    description: str
    subject: str
    evidence: str = ""
    remediation: str = ""
    mitre: str = ""

    def sort_key(self) -> tuple[int, str, str]:
        return (-int(self.severity), self.rule_id, self.subject)
