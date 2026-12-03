"""Reports: Markdown, JSON, SARIF.

Markdown leads with the score and the one-line verdict, because that is what an
executive reads. The detail underneath is for whoever has to fix it.
"""

from __future__ import annotations

import json
from typing import Any

from adsaudit import __version__
from adsaudit.models import Directory, Finding, Severity
from adsaudit.score import domain_score, grade

__all__ = ["render_markdown", "render_json", "render_sarif", "RENDERERS"]

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_RULE_TITLES = {
    "ADS101": "Kerberoastable account",
    "ADS102": "AS-REP roastable account",
    "ADS103": "Password never expires",
    "ADS104": "Password not required",
    "ADS105": "Stale enabled account",
    "ADS106": "Credentials in description",
    "ADS107": "SID history present",
    "ADS108": "Unconstrained delegation",
    "ADS109": "Disabled but privileged",
    "ADS201": "Privileged group oversized",
    "ADS202": "Group nested into privileged group",
    "ADS203": "Orphaned AdminCount",
    "ADS301": "Weak lockout policy",
    "ADS302": "Weak password policy",
    "ADS401": "DCSync rights to non-privileged principal",
    "ADS402": "Dangerous permission on privileged object",
}


def _counts(findings: list[Finding]) -> dict[Severity, int]:
    counts = dict.fromkeys(Severity, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def render_markdown(directory: Directory, findings: list[Finding]) -> str:
    score = domain_score(findings)
    counts = _counts(findings)

    lines: list[str] = []
    add = lines.append

    add("# Active Directory Security Audit")
    add("")
    add(f"**Domain:** `{directory.domain or 'exported directory'}`")
    add("")
    add(f"## Score: {score}/100 — grade {grade(score)}")
    add("")
    add("| Severity | Count |")
    add("|---|---|")
    for severity in sorted(Severity, reverse=True):
        add(f"| {severity.label} | {counts[severity]} |")
    add(f"| **Total** | **{len(findings)}** |")
    add("")
    add(
        f"**Inventory:** {len(directory.users)} users · {len(directory.groups)} groups · "
        f"{len(directory.computers)} computers · {len(directory.aces)} ACL entries"
    )
    add("")

    add("## Findings")
    add("")
    if not findings:
        add("No issues were identified by the enabled rules.")
        add("")
    else:
        for severity in sorted(Severity, reverse=True):
            group = [f for f in findings if f.severity is severity]
            if not group:
                continue
            add(f"### {severity.label} ({len(group)})")
            add("")
            for finding in group:
                add(f"#### [{finding.rule_id}] {finding.title} — `{finding.subject}`")
                add("")
                add(finding.description)
                add("")
                if finding.evidence:
                    add(f"- **Evidence:** `{_oneline(finding.evidence)}`")
                if finding.mitre:
                    add(f"- **ATT&CK:** {finding.mitre}")
                if finding.remediation:
                    add(f"- **Remediation:** {finding.remediation}")
                add("")

    add("---")
    add("")
    add(
        "This audit analysed an exported snapshot of the directory. Nothing was "
        "queried live, and no credentials were used."
    )
    add("")
    return "\n".join(lines)


def render_json(directory: Directory, findings: list[Finding]) -> str:
    payload: dict[str, Any] = {
        "tool": {"name": "adsaudit", "version": __version__},
        "domain": directory.domain,
        "score": domain_score(findings),
        "grade": grade(domain_score(findings)),
        "inventory": {
            "users": len(directory.users),
            "groups": len(directory.groups),
            "computers": len(directory.computers),
            "aces": len(directory.aces),
        },
        "summary": {s.label: n for s, n in _counts(findings).items() if n},
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.label,
                "title": f.title,
                "subject": f.subject,
                "description": f.description,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "mitre": f.mitre,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


def render_sarif(directory: Directory, findings: list[Finding]) -> str:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": _RULE_TITLES.get(finding.rule_id, finding.title)},
                "help": {"text": finding.remediation or finding.title},
                "properties": {
                    "security-severity": {
                        Severity.CRITICAL: "9.5",
                        Severity.HIGH: "8.0",
                        Severity.MEDIUM: "5.5",
                    }.get(finding.severity, "2.0")
                },
            },
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.subject}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"ad://{finding.subject}"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity.label,
                    "mitre": finding.mitre,
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "adsaudit",
                        "version": __version__,
                        "informationUri": (
                            "https://github.com/archon-invictus/active-directory-security-auditor"
                        ),
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _oneline(text: str, limit: int = 200) -> str:
    flat = " ".join(text.split()).replace("`", "'")
    return flat if len(flat) <= limit else flat[:limit] + "..."


RENDERERS = {"md": render_markdown, "json": render_json, "sarif": render_sarif}
