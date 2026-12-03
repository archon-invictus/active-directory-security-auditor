"""Command line interface.

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage error or unreadable export
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from adsaudit import __version__
from adsaudit.graph import PrivilegeGraph
from adsaudit.ingest import IngestError, load_directory
from adsaudit.models import Severity
from adsaudit.report import RENDERERS
from adsaudit.rules import run_rules
from adsaudit.score import domain_score, grade

_FORMATS = ("md", "json", "sarif")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adsaudit",
        description="Offline Active Directory security audit.",
    )
    parser.add_argument("--version", action="version", version=f"adsaudit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit an exported directory snapshot")
    audit.add_argument("export", help="ADRecon CSV, or a JSON export")
    audit.add_argument("--format", default="md", help="comma-separated: md,json,sarif")
    audit.add_argument("--out", default="reports", help="output directory")
    audit.add_argument("--top", type=int, default=10, help="findings to print")
    audit.add_argument(
        "--fail-on",
        choices=[s.name.lower() for s in Severity],
        default="high",
        help="exit non-zero at or above this severity (default: high)",
    )

    paths = sub.add_parser("paths", help="show privilege paths to privileged groups")
    paths.add_argument("export")

    sub.add_parser("rules", help="list the audit rules")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "rules":
        from adsaudit.report import _RULE_TITLES

        for rule_id, title in sorted(_RULE_TITLES.items()):
            print(f"{rule_id}  {title}")
        return 0

    try:
        directory = load_directory(args.export)
    except IngestError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    graph = PrivilegeGraph(directory)

    if args.command == "paths":
        return _paths(directory, graph)

    findings = run_rules(directory, graph)
    score = domain_score(findings)

    print(f"domain    : {directory.domain}")
    print(
        f"inventory : {len(directory.users)} users · {len(directory.groups)} groups · "
        f"{len(directory.computers)} computers"
    )
    print(f"score     : {score}/100 (grade {grade(score)})")
    print(f"findings  : {len(findings)}")

    for finding in findings[: max(0, args.top)]:
        print(
            f"  [{finding.severity.label:<8}] {finding.rule_id}  "
            f"{finding.title} — {finding.subject}"
        )
    if len(findings) > args.top:
        print(f"  … {len(findings) - args.top} more")

    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    unknown = [f for f in formats if f not in _FORMATS]
    if unknown:
        print(f"unknown format(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"ad-audit-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}"
    for name in formats:
        path = out / f"{stem}.{name}"
        path.write_text(RENDERERS[name](directory, findings), encoding="utf-8")
        print(f"report    : {path}")

    return 1 if any(f.severity >= Severity.parse(args.fail_on) for f in findings) else 0


def _paths(directory, graph: PrivilegeGraph) -> int:  # noqa: ANN001
    targets = [*directory.users, *directory.groups, *directory.computers]
    found = 0
    for name in sorted(targets):
        path = graph.path_to_privileged(name)
        if not path or len(path) < 2:
            continue
        # path[0] is the principal itself; print it once, then the groups.
        print(f"{name:<28} → {' → '.join(path[1:])}")
        found += 1

    if not found:
        print("no privilege paths found")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
