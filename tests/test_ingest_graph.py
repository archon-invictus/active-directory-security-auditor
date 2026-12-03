"""Ingest and the privilege graph."""

import json
from pathlib import Path

import pytest

from adsaudit.graph import PrivilegeGraph, short_name
from adsaudit.ingest import IngestError, load_directory, to_epoch
from adsaudit.models import Directory, Group, User

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


# --- timestamps --------------------------------------------------------------


def test_epoch_passthrough():
    assert to_epoch(1700000000) == 1700000000.0


def test_iso_timestamp():
    assert to_epoch("1970-01-01T00:01:00+00:00") == pytest.approx(60.0)


def test_us_date_format():
    assert to_epoch("12/31/2023 23:59:59") > 0


def test_never_is_zero():
    for value in ("", None, "Never", "N/A", "-", "0"):
        assert to_epoch(value) == 0.0


def test_unparseable_is_zero():
    assert to_epoch("banana") == 0.0


# --- ingest ------------------------------------------------------------------


def test_json_example_loads():
    directory = load_directory(EXAMPLES / "directory.json")
    assert directory.domain == "corp.example.test"
    assert len(directory.users) == 9
    assert len(directory.groups) == 4
    assert len(directory.computers) == 2
    assert len(directory.aces) == 2


def test_json_policy_is_loaded():
    directory = load_directory(EXAMPLES / "directory.json")
    assert directory.policy.lockout_threshold == 0
    assert directory.policy.min_pwd_length == 7


def test_csv_example_loads():
    directory = load_directory(EXAMPLES / "adrecon.csv")
    assert "administrator" in directory.users
    assert "svc_sql" in directory.users
    assert "domain admins" in directory.groups
    assert "web01$" in directory.computers


def test_csv_parses_spn_list():
    directory = load_directory(EXAMPLES / "adrecon.csv")
    assert directory.users["svc_sql"].spns == ["MSSQLSvc/db01:1433"]


def test_csv_parses_description():
    directory = load_directory(EXAMPLES / "adrecon.csv")
    assert "Winter2024" in directory.users["temp.vendor"].description


def test_missing_file_raises():
    with pytest.raises(IngestError):
        load_directory("/nonexistent/export.csv")


def test_empty_file_raises(tmp_path):
    path = tmp_path / "empty.csv"
    path.write_text("")
    with pytest.raises(IngestError, match="empty"):
        load_directory(path)


def test_bad_json_raises(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(IngestError, match="invalid JSON"):
        load_directory(path)


def test_json_list_shape(tmp_path):
    path = tmp_path / "list.json"
    path.write_text(json.dumps([{"objectClass": "user", "sAMAccountName": "a"}]))
    assert "a" in load_directory(path).users


# --- graph -------------------------------------------------------------------


def _directory() -> Directory:
    directory = Directory(domain="t")
    directory.add_group(Group(sam="Domain Admins", members=["admin1"]))
    directory.add_group(Group(sam="Helpdesk", members=["jdoe"], member_of=["Domain Admins"]))
    directory.add_group(Group(sam="IT", members=["Helpdesk"]))
    directory.add_user(User(sam="jdoe", member_of=["Helpdesk"]))
    directory.add_user(User(sam="admin1", member_of=["Domain Admins"]))
    return directory


def test_short_name_strips_dn():
    assert short_name("CN=Domain Admins,CN=Users,DC=x") == "domain admins"
    assert short_name("jdoe") == "jdoe"


def test_direct_membership_is_privileged():
    graph = PrivilegeGraph(_directory())
    assert graph.is_privileged("admin1")


def test_nested_membership_is_privileged():
    """jdoe is only in Helpdesk, which is in Domain Admins."""
    graph = PrivilegeGraph(_directory())
    assert graph.is_privileged("jdoe")


def test_path_is_shortest_chain():
    graph = PrivilegeGraph(_directory())
    assert graph.path_to_privileged("jdoe") == ["jdoe", "helpdesk", "domain admins"]


def test_unprivileged_user_has_no_path():
    directory = _directory()
    directory.add_user(User(sam="nobody"))
    graph = PrivilegeGraph(directory)
    assert graph.path_to_privileged("nobody") is None


def test_effective_members_resolves_transitively():
    graph = PrivilegeGraph(_directory())
    members = graph.effective_members("Domain Admins")
    # jdoe is two hops away (jdoe → Helpdesk → Domain Admins).
    assert {"admin1", "helpdesk", "jdoe"} <= members


def test_group_containing_privileged_group_is_not_a_member():
    """IT holds Helpdesk, so IT sits above it — it is not inside Domain Admins."""
    graph = PrivilegeGraph(_directory())
    assert "it" not in graph.effective_members("Domain Admins")
    assert graph.is_privileged("it") is False


def test_privileged_groups_only_lists_present_ones():
    graph = PrivilegeGraph(_directory())
    assert graph.privileged_groups == {"domain admins"}


def test_nested_groups_reports_the_chain():
    graph = PrivilegeGraph(_directory())
    found = {name for name, _, _ in graph.nested_groups()}
    assert "helpdesk" in found


def test_example_graph_finds_nested_helpdesk():
    directory = load_directory(EXAMPLES / "directory.json")
    graph = PrivilegeGraph(directory)
    assert graph.path_to_privileged("j.rivera") == ["j.rivera", "helpdesk", "domain admins"]
