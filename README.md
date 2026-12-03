# active-directory-security-auditor

**Offline Active Directory security audit.** Ingest an export, find privilege paths and
misconfigurations, get a score.

```bash
pip install active-directory-security-auditor
adsaudit audit examples/directory.json --format md,sarif
```

Zero dependencies. No domain controller, no credentials, no live LDAP — it analyses a snapshot.

---

## Why offline

A live AD audit needs domain credentials and a reachable DC, which means it cannot be tested in CI
and cannot be demoed safely. It is also not how engagements actually run: you collect once, then
analyse deeply and repeatedly.

So the input is an export — ADRecon CSV, `Get-ADUser | Export-Csv`, or JSON — and everything after
that is pure analysis. That makes the tool reproducible: the same export always produces the same
findings.

```
adsaudit audit corp-export.csv
```

---

## The thing that is hard to do by hand

Group nesting. A user who is "just in Helpdesk" is a Domain Admin if Helpdesk is nested into a
group that is nested into Domain Admins — and that is invisible in a flat CSV.

```
$ adsaudit paths examples/directory.json

j.rivera                     → helpdesk → domain admins
helpdesk                     → domain admins
disabled.admin               → domain admins
```

The graph resolves effective membership transitively and reports the **shortest chain**, so every
finding can show *why* rather than just *that*.

---

## Example audit

```
$ adsaudit audit examples/directory.json

domain    : corp.example.test
inventory : 9 users · 4 groups · 2 computers
score     : 0/100 (grade F)
findings  : 18
  [CRITICAL] ADS106  Credentials in the account description — temp.vendor
  [CRITICAL] ADS108  Unconstrained delegation on a computer — WEB01$
  [CRITICAL] ADS401  DCSync rights granted to a non-privileged principal — Domain Users
  [HIGH    ] ADS101  Kerberoastable account — svc_backup
  [HIGH    ] ADS102  AS-REP roastable account — j.rivera
  [HIGH    ] ADS202  Group is nested into a privileged group — helpdesk
  [HIGH    ] ADS301  No account lockout policy — corp.example.test
  …
```

A deliberately broken example, hence the F. Run it on your own export to get your own number.

---

## Rules

Sixteen rules across four families. Full detail in [docs/RULES.md](docs/RULES.md).

| Family | Rules |
|---|---|
| **Accounts** | Kerberoastable (ADS101), AS-REP roastable (ADS102), password never expires (ADS103), password not required (ADS104), stale enabled account (ADS105), credentials in description (ADS106), SID history (ADS107), unconstrained delegation (ADS108), disabled but privileged (ADS109) |
| **Groups** | Privileged group oversized (ADS201), group nested into a privileged group (ADS202), orphaned AdminCount (ADS203) |
| **Policy** | No or weak lockout (ADS301), weak minimum password length (ADS302) |
| **Permissions** | DCSync rights to a non-privileged principal (ADS401), dangerous ACE on a privileged object (ADS402) |

Each finding carries ATT&CK technique, evidence, and remediation.

## Scoring

`100 − Σ weights`, floored at 0. Weights are published: CRITICAL 25, HIGH 10, MEDIUM 4, LOW 1.

| Grade | Score |
|---|---|
| A | 90+ |
| B | 75–89 |
| C | 60–74 |
| D | 40–59 |
| E | 20–39 |
| F | 0–19 |

A blunt number with published arithmetic beats a black box: an administrator can see exactly what
is dragging the score down and argue with the weights if they disagree.

---

## Input formats

**CSV** — ADRecon, or `Get-ADUser -Properties * | Export-Csv`. Column matching is case-insensitive
and ignores spaces and underscores, because exports get hand-edited constantly.

```csv
ObjectClass,SamAccountName,Name,Enabled,LastLogonDate,ServicePrincipalName,Description,MemberOf,AdminCount
user,svc_sql,SQL service,TRUE,2023-12-02 10:00:00,MSSQLSvc/db01:1433,,,0
group,Domain Admins,Domain Admins,TRUE,,,,"CN=Users",1
```

**JSON** — carries what CSV cannot: policy and ACLs.

```json
{
  "domain": "corp.example.test",
  "policy": {"min_pwd_length": 7, "lockout_threshold": 0},
  "users": [...], "groups": [...], "computers": [...],
  "aces": [{"target": "DC=corp", "trustee": "Domain Users",
            "right": "Replicating Directory Changes All"}]
}
```

`ADS401` and `ADS402` need the `aces` block; everything else works from users, groups and computers
alone.

## Commands

```bash
adsaudit audit <export> [--format md,json,sarif] [--out DIR] [--top N] [--fail-on SEV]
adsaudit paths <export>     # every chain to a privileged group
adsaudit rules              # list the rules
```

Exit codes: `0` no findings at or above `--fail-on`, `1` findings, `2` usage or parse error.

```yaml
# CI gate: fail the build on a new critical AD misconfiguration
- run: pip install active-directory-security-auditor
- run: adsaudit audit export.json --fail-on critical --format sarif --out reports
```

## Design notes

**Rules are pure functions** of the directory plus the graph — no I/O, no globals. The whole suite
runs in under 100 ms.

**The graph is anchored on well-known privileged groups**, not on `adminCount`. `adminCount` is a
leftover marker that survives removal from a group, which is exactly why ADS203 exists.

**ACL rules skip privileged trustees.** Granting DCSync to Domain Admins is not a finding — it is
redundant. The rule fires only when a *non-privileged* principal holds the right, which is what
makes it actionable.

**Missing data is not a finding.** If the export has no `aces` block, ADS401 and ADS402 are simply
silent rather than assuming the worst.

## Limitations

Stated plainly:

- **It analyses a snapshot.** Changes between exports are invisible; there is no timeline.
- **CSV cannot express ACLs.** DCSync and ACE findings need the JSON format.
- **No AD CS (ESC1–ESC8) checks.** Certificate template abuse is the most common modern AD
  escalation path and is not covered yet — the biggest gap.
- **No trust analysis.** Cross-domain trust configuration is not modelled.
- **`lastLogon` semantics vary.** Exports may contain `lastLogon`, `lastLogonTimestamp` or a
  replicated approximation; stale-account findings depend on which one you exported.
- **Scores are not comparable across organisations.** The weights are a starting point.

## Roadmap

- [ ] AD CS template analysis (ESC1, ESC4, ESC8)
- [ ] Trust and SID-filtering checks
- [ ] Timeline diff between two exports ("what changed since last month")
- [ ] LAPS and gMSA adoption reporting
- [ ] Attack-path visualisation

## Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest -q      # 54 tests, no network, no domain controller
./.venv/bin/ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
