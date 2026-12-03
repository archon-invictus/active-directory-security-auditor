"""Rules, scoring, reports and the CLI."""

import json
from pathlib import Path

from adsaudit.cli import main
from adsaudit.graph import PrivilegeGraph
from adsaudit.ingest import load_directory
from adsaudit.models import Directory, Group, Policy, User
from adsaudit.report import render_json, render_markdown, render_sarif
from adsaudit.rules import run_rules
from adsaudit.score import domain_score, grade

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
NOW = 1_700_000_000.0


def _audit() -> tuple[Directory, list]:
    directory = load_directory(EXAMPLES / "directory.json")
    return directory, run_rules(directory, PrivilegeGraph(directory), now=NOW)


def _ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


def _empty_directory() -> Directory:
    directory = Directory(domain="clean.test")
    directory.policy = Policy(min_pwd_length=14, lockout_threshold=5, lockout_duration_minutes=15)
    directory.add_group(Group(sam="Domain Admins", members=["admin"]))
    directory.add_user(User(sam="admin", member_of=["Domain Admins"], last_logon=NOW - 3600))
    return directory


# --- rules -------------------------------------------------------------------


def test_example_triggers_every_rule_family():
    _, findings = _audit()
    ids = _ids(findings)
    assert {"ADS101", "ADS102", "ADS106", "ADS108", "ADS201", "ADS202",
            "ADS301", "ADS302", "ADS401", "ADS402"} <= ids


def test_kerberoastable_requires_an_spn():
    directory = Directory()
    directory.add_user(User(sam="plain", last_logon=NOW))
    assert "ADS101" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_machine_accounts_are_not_kerberoastable():
    directory = Directory()
    directory.add_user(User(sam="SRV01$", spns=["HOST/srv01"]))
    assert "ADS101" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_weak_encryption_raises_kerberoast_severity():
    _, findings = _audit()
    kerberoast = [f for f in findings if f.rule_id == "ADS101"]
    assert any(f.severity.name == "HIGH" for f in kerberoast)


def test_clean_directory_has_no_findings():
    directory = _empty_directory()
    assert run_rules(directory, PrivilegeGraph(directory), now=NOW) == []


def test_password_in_description_is_critical():
    _, findings = _audit()
    finding = next(f for f in findings if f.rule_id == "ADS106")
    assert finding.severity.name == "CRITICAL"
    assert finding.subject == "temp.vendor"


def test_credentials_pattern_needs_a_password_marker():
    directory = Directory()
    directory.add_user(User(sam="a", description="works in finance", last_logon=NOW))
    assert "ADS106" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_unconstrained_delegation_is_critical_on_computers():
    _, findings = _audit()
    finding = next(f for f in findings if f.rule_id == "ADS108")
    assert finding.severity.name == "CRITICAL"


def test_dcsync_to_privileged_principal_is_not_reported():
    directory = _empty_directory()
    from adsaudit.models import Ace

    directory.aces.append(Ace(target="DC=x", trustee="Domain Admins",
                              right="Replicating Directory Changes All"))
    assert "ADS401" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_dcsync_to_unprivileged_principal_is_critical():
    _, findings = _audit()
    finding = next(f for f in findings if f.rule_id == "ADS401")
    assert finding.severity.name == "CRITICAL"


def test_stale_account_respects_threshold():
    directory = Directory()
    directory.add_user(User(sam="recent", last_logon=NOW - 3600))
    assert "ADS105" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))

    directory.add_user(User(sam="stale", last_logon=NOW - 400 * 86400))
    assert "ADS105" in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_never_logged_on_is_not_stale():
    directory = Directory()
    directory.add_user(User(sam="never", last_logon=0))
    assert "ADS105" not in _ids(run_rules(directory, PrivilegeGraph(directory), now=NOW))


def test_findings_are_sorted_by_severity():
    _, findings = _audit()
    severities = [int(f.severity) for f in findings]
    assert severities == sorted(severities, reverse=True)


# --- scoring -----------------------------------------------------------------


def test_clean_directory_scores_100():
    assert domain_score([]) == 100


def test_score_is_floored_at_zero():
    from adsaudit.models import Finding, Severity

    many = [Finding("X", Severity.CRITICAL, "t", "d", "s") for _ in range(10)]
    assert domain_score(many) == 0


def test_score_decreases_with_severity():
    from adsaudit.models import Finding, Severity

    high = domain_score([Finding("X", Severity.HIGH, "t", "d", "s")])
    low = domain_score([Finding("X", Severity.LOW, "t", "d", "s")])
    assert high < low


def test_grade_boundaries():
    assert grade(95) == "A"
    assert grade(80) == "B"
    assert grade(65) == "C"
    assert grade(45) == "D"
    assert grade(25) == "E"
    assert grade(5) == "F"


# --- reports -----------------------------------------------------------------


def test_markdown_has_score_and_findings():
    directory, findings = _audit()
    text = render_markdown(directory, findings)
    assert "# Active Directory Security Audit" in text
    assert "Score:" in text
    assert "ADS106" in text


def test_markdown_clean_case():
    directory = _empty_directory()
    assert "No issues were identified" in render_markdown(directory, [])


def test_json_report_is_valid():
    directory, findings = _audit()
    payload = json.loads(render_json(directory, findings))
    assert payload["tool"]["name"] == "adsaudit"
    assert payload["domain"] == "corp.example.test"
    assert payload["findings"]
    assert {"rule_id", "severity", "subject"} <= set(payload["findings"][0])


def test_sarif_has_rules_and_results():
    directory, findings = _audit()
    sarif = json.loads(render_sarif(directory, findings))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "adsaudit"
    assert run["results"]
    assert {r["level"] for r in run["results"]} <= {"error", "warning", "note"}


# --- CLI ---------------------------------------------------------------------


def test_audit_example_exits_one(tmp_path, capsys):
    code = main(["audit", str(EXAMPLES / "directory.json"), "--out", str(tmp_path)])
    assert code == 1
    assert "score" in capsys.readouterr().out


def test_audit_writes_requested_formats(tmp_path):
    main(["audit", str(EXAMPLES / "directory.json"), "--format", "md,json,sarif",
          "--out", str(tmp_path)])
    assert len(list(tmp_path.glob("*.md"))) == 1
    assert len(list(tmp_path.glob("*.json"))) == 1
    assert len(list(tmp_path.glob("*.sarif"))) == 1


def test_audit_missing_file_exits_two(tmp_path):
    assert main(["audit", str(tmp_path / "nope.json"), "--out", str(tmp_path)]) == 2


def test_audit_unknown_format_exits_two(tmp_path):
    assert main(["audit", str(EXAMPLES / "directory.json"), "--format", "pdf",
                 "--out", str(tmp_path)]) == 2


def test_fail_on_critical_can_pass(tmp_path):
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({
        "domain": "clean.test",
        "policy": {"min_pwd_length": 14, "lockout_threshold": 5},
        "groups": [{"sAMAccountName": "Domain Admins", "member": ["admin"]}],
        "users": [{"sAMAccountName": "admin", "memberOf": ["CN=Domain Admins,CN=Users,DC=x"]}],
    }))
    assert main(["audit", str(clean), "--fail-on", "high", "--out", str(tmp_path)]) == 0


def test_paths_command_shows_nesting(capsys):
    assert main(["paths", str(EXAMPLES / "directory.json")]) == 0
    out = capsys.readouterr().out
    assert "j.rivera" in out
    assert "helpdesk" in out


def test_paths_does_not_repeat_principal(capsys):
    main(["paths", str(EXAMPLES / "directory.json")])
    line = next(
        text for text in capsys.readouterr().out.splitlines() if text.startswith("j.rivera")
    )
    assert "j.rivera → j.rivera" not in line


def test_rules_command_lists_every_rule(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    for rule_id in ("ADS101", "ADS201", "ADS301", "ADS401"):
        assert rule_id in out


def test_csv_export_is_auditable(tmp_path):
    assert main(["audit", str(EXAMPLES / "adrecon.csv"), "--out", str(tmp_path)]) == 1
