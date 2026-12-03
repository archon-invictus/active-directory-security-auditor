"""Ingest directory exports.

Two shapes, both common in real engagements:

* **CSV** — what ADRecon or `Get-ADUser -Properties * | Export-Csv` produces. Rows
  are mixed object classes, distinguished by an ``ObjectClass`` column.
* **JSON** — ``{"users": [...], "groups": [...], "computers": [...], "policy": {...}}``
  or a flat list of objects with ``objectClass``.

Column matching is tolerant: case-insensitive, and ``PasswordLastSet``,
``password_last_set`` and ``Password Last Set`` are the same key. Exports are
hand-edited constantly, and an auditor that breaks on a space is useless.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from adsaudit.models import Ace, Computer, Directory, Group, Policy, User

__all__ = ["load_directory", "IngestError", "to_epoch"]

_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}")
_TRUE = {"true", "1", "yes", "y", "enabled"}
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class IngestError(ValueError):
    """Raised when an export cannot be understood."""


def to_epoch(value: Any) -> float:
    """Parse the date formats exports actually contain. 0.0 when absent."""
    if value in (None, "", "0", "Never", "never", "N/A", "-"):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip()
    if not text:
        return 0.0

    if text.isdigit():
        return float(text)

    if _ISO.match(text):
        cleaned = text.replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(cleaned).timestamp()
        except ValueError:
            pass

    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%m/%d/%Y", "%d/%m/%Y", "%Y%m%d%H%M%S.0Z"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC).timestamp()
        except ValueError:
            continue

    return 0.0


def load_directory(path: str | Path) -> Directory:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise IngestError(f"{source}: {exc}") from exc

    stripped = text.lstrip()
    if not stripped:
        raise IngestError(f"{source}: file is empty")

    if stripped[0] in "[{":
        return _from_json(stripped, source)
    return _from_csv(text, source)


# -- CSV ----------------------------------------------------------------------


def _from_csv(text: str, source: Path) -> Directory:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise IngestError(f"{source}: no header row")

    directory = Directory(domain=source.stem)
    for raw in reader:
        row = {_key(k): v for k, v in raw.items() if k}
        if not row:
            continue

        object_class = str(row.get("objectclass", "")).lower()
        if "group" in object_class:
            directory.add_group(_group(row))
        elif "computer" in object_class:
            directory.add_computer(_computer(row))
        elif "user" in object_class or "person" in object_class or row.get("samaccountname"):
            directory.add_user(_user(row))

    if not directory.users and not directory.groups:
        raise IngestError(f"{source}: no user or group rows found")
    return directory


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.strip().lower())


def _first(row: dict[str, str], *names: str) -> str:
    for name in names:
        value = row.get(name)
        if value:
            return str(value).strip()
    return ""


def _flag(row: dict[str, str], *names: str) -> bool:
    value = _first(row, *names).lower()
    return value in _TRUE


def _list(row: dict[str, str], *names: str) -> list[str]:
    raw = _first(row, *names)
    if not raw:
        return []
    return [part.strip() for part in re.split(r"[;,]", raw) if part.strip()]


def _int_or_zero(value: str) -> int:
    return int(value) if value.isdigit() else 0


def _user(row: dict[str, str]) -> User:
    etypes = _first(row, "msdssupportedencryptiontypes")
    return User(
        sam=_first(row, "samaccountname", "sam") or "?",
        name=_first(row, "name", "displayname"),
        enabled=_flag(row, "enabled"),
        pwd_last_set=to_epoch(_first(row, "passwordlastset", "pwdlastset")),
        last_logon=to_epoch(_first(row, "lastlogondate", "lastlogon", "lastlogontimestamp")),
        pwd_never_expires=_flag(row, "passwordneverexpires"),
        pwd_notreqd=_flag(row, "passwordnotrequired"),
        dont_req_preauth=_flag(row, "doesnotrequirepreauth", "dontreqpreauth"),
        admin_count=_int_or_zero(_first(row, "admincount")),
        spns=_list(row, "serviceprincipalname", "serviceprincipalnames"),
        description=_first(row, "description"),
        member_of=_list(row, "memberof"),
        sid_history=bool(_list(row, "sidhistory")),
        trusted_for_delegation=_flag(row, "trustedfordelegation"),
        allowed_to_delegate_to=_list(row, "allowedtodelegateto"),
        etypes=int(etypes) if etypes.isdigit() else None,
    )


def _group(row: dict[str, str]) -> Group:
    admin = _first(row, "admincount")
    return Group(
        sam=_first(row, "samaccountname", "sam") or "?",
        name=_first(row, "name"),
        members=_list(row, "member", "members"),
        member_of=_list(row, "memberof"),
        admin_count=int(admin) if admin.isdigit() else 0,
        description=_first(row, "description"),
    )


def _computer(row: dict[str, str]) -> Computer:
    return Computer(
        sam=_first(row, "samaccountname", "sam") or "?",
        name=_first(row, "name", "dnshostname"),
        enabled=_flag(row, "enabled"),
        last_logon=to_epoch(_first(row, "lastlogondate", "lastlogon")),
        trusted_for_delegation=_flag(row, "trustedfordelegation"),
        allowed_to_delegate_to=_list(row, "allowedtodelegateto"),
        operating_system=_first(row, "operatingsystem"),
        member_of=_list(row, "memberof"),
    )


# -- JSON ---------------------------------------------------------------------


def _from_json(text: str, source: Path) -> Directory:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IngestError(f"{source}: invalid JSON: {exc}") from exc

    domain = str(payload.get("domain", source.stem)) if isinstance(payload, dict) else source.stem
    directory = Directory(domain=domain)

    if isinstance(payload, list):
        for record in payload:
            _add_object(directory, record)
        return directory

    if not isinstance(payload, dict):
        raise IngestError(f"{source}: expected an object or a list")

    for record in payload.get("users", []):
        directory.add_user(_json_user(record))
    for record in payload.get("groups", []):
        directory.add_group(_json_group(record))
    for record in payload.get("computers", []):
        directory.add_computer(_json_computer(record))

    policy = payload.get("policy")
    if isinstance(policy, dict):
        directory.policy = Policy(
            min_pwd_length=int(policy.get("min_pwd_length", 0) or 0),
            lockout_threshold=int(policy.get("lockout_threshold", 0) or 0),
            lockout_duration_minutes=int(policy.get("lockout_duration_minutes", 0) or 0),
            max_pwd_age_days=int(policy.get("max_pwd_age_days", 0) or 0),
        )

    for record in payload.get("aces", []):
        directory.aces.append(
            Ace(
                target=str(record.get("target", "")),
                trustee=str(record.get("trustee", "")),
                right=str(record.get("right", "")),
            )
        )

    return directory


def _add_object(directory: Directory, record: dict[str, Any]) -> None:
    kind = str(record.get("objectClass") or record.get("objectclass") or "").lower()
    if "group" in kind:
        directory.add_group(_json_group(record))
    elif "computer" in kind:
        directory.add_computer(_json_computer(record))
    else:
        directory.add_user(_json_user(record))


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v]
    if isinstance(value, str) and value:
        return [part.strip() for part in re.split(r"[;,]", value) if part.strip()]
    return []


def _json_user(record: dict[str, Any]) -> User:
    etypes = record.get("msDS-SupportedEncryptionTypes") or record.get("etypes")
    return User(
        sam=str(record.get("sAMAccountName") or record.get("sam") or "?"),
        name=str(record.get("name") or ""),
        enabled=bool(record.get("enabled", True)),
        pwd_last_set=to_epoch(record.get("pwdLastSet") or record.get("password_last_set")),
        last_logon=to_epoch(record.get("lastLogon") or record.get("last_logon")),
        pwd_never_expires=bool(record.get("passwordNeverExpires", False)),
        pwd_notreqd=bool(record.get("passwordNotRequired", False)),
        dont_req_preauth=bool(record.get("dontReqPreAuth", False)),
        admin_count=int(record.get("adminCount", 0) or 0),
        spns=_as_list(record.get("servicePrincipalName")),
        description=str(record.get("description") or ""),
        member_of=_as_list(record.get("memberOf")),
        sid_history=bool(record.get("sIDHistory")),
        trusted_for_delegation=bool(record.get("trustedForDelegation", False)),
        allowed_to_delegate_to=_as_list(record.get("allowedToDelegateTo")),
        etypes=int(etypes) if str(etypes or "").isdigit() else None,
    )


def _json_group(record: dict[str, Any]) -> Group:
    return Group(
        sam=str(record.get("sAMAccountName") or record.get("sam") or "?"),
        name=str(record.get("name") or ""),
        members=_as_list(record.get("member") or record.get("members")),
        member_of=_as_list(record.get("memberOf")),
        admin_count=int(record.get("adminCount", 0) or 0),
        description=str(record.get("description") or ""),
    )


def _json_computer(record: dict[str, Any]) -> Computer:
    return Computer(
        sam=str(record.get("sAMAccountName") or record.get("sam") or "?"),
        name=str(record.get("name") or ""),
        enabled=bool(record.get("enabled", True)),
        last_logon=to_epoch(record.get("lastLogon") or record.get("last_logon")),
        trusted_for_delegation=bool(record.get("trustedForDelegation", False)),
        allowed_to_delegate_to=_as_list(record.get("allowedToDelegateTo")),
        operating_system=str(record.get("operatingSystem") or ""),
        member_of=_as_list(record.get("memberOf")),
    )
