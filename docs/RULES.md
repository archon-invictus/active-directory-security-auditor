# Rule reference

Sixteen rules. Each one names the attack it enables, so a finding can be argued with rather than
just obeyed.

## Accounts

### ADS101 — Kerberoastable account

**Severity:** HIGH when RC4 is available, MEDIUM when AES-only.
**Attack:** T1558.003

Any authenticated user can request a service ticket for an account with an SPN and crack the
encrypted material offline. No elevated access is needed to start.

Fires when: enabled, not a machine account, has at least one SPN.
Severity rises when `msDS-SupportedEncryptionTypes` is unset or does not force AES.

**Fix:** gMSA with a 120-character random password, and AES-only encryption types.

---

### ADS102 — AS-REP roastable account

**Severity:** HIGH · **Attack:** T1558.004

`DONT_REQ_PREAUTH` lets an **unauthenticated** attacker request a ticket and crack it offline. This
is worse than Kerberoasting because it needs no credentials at all.

**Fix:** clear "Do not require Kerberos preauthentication".

---

### ADS103 — Password never expires on a sensitive account

**Severity:** HIGH for privileged, MEDIUM for service accounts.

An old password is a permanent password until someone notices. Fires only for privileged accounts
or accounts with SPNs — a never-expiring password on an ordinary user is a policy question, not a
finding.

**Fix:** gMSA for services; long random passphrases with rotation for humans.

---

### ADS104 — Account does not require a password

**Severity:** HIGH · **Attack:** T1078

`PASSWORD_NOT_REQD` means an empty password authenticates. Almost always a leftover from a scripted
provisioning step.

---

### ADS105 — Stale enabled account

**Severity:** MEDIUM if privileged, LOW otherwise.

Enabled, human, and no logon for 180+ days. Dormant accounts are rarely monitored and rarely
rotated, which makes them attractive. Accounts with no logon timestamp at all are **not** flagged —
missing data is not evidence.

---

### ADS106 — Credentials in the account description

**Severity:** CRITICAL · **Attack:** T1552.001

The description field is readable by every authenticated user. A password there is a plaintext
credential in a directory-wide readable field.

Detected with a pattern (`password:`, `pwd=`, `credential:`), not a keyword, so "works in finance"
does not fire.

**Fix:** remove it and rotate the credential — assume it is already known.

---

### ADS107 — SID history present

**Severity:** HIGH · **Attack:** T1134.005

Normal after a domain migration, and a standard persistence mechanism otherwise: it keeps access
after the original account is removed.

---

### ADS108 — Unconstrained delegation

**Severity:** CRITICAL on computers, HIGH on users.

A host trusted for unconstrained delegation captures reusable tickets from anyone who authenticates
to it. Replaying one impersonates that user anywhere in the domain — including a Domain Admin.

The single most dangerous finding this tool produces.

**Fix:** remove the flag, add privileged accounts to **Protected Users**, set "Account is sensitive
and cannot be delegated".

---

### ADS109 — Disabled account still privileged

**Severity:** LOW

Disabled is not removed. Re-enabling restores administrative access instantly, and nobody is
watching a disabled account.

---

## Groups

### ADS201 — Privileged group oversized

**Severity:** HIGH · Threshold: more than 5 effective members.

Counts **effective** members through nesting, not the direct member list. Every member of Domain
Admins is a path to domain compromise.

---

### ADS202 — Group nested into a privileged group

**Severity:** HIGH

The finding that flat exports hide. Whoever manages the nested group can grant domain admin without
ever touching a privileged group.

Evidence is the full chain: `j.rivera → helpdesk → domain admins`.

---

### ADS203 — Orphaned AdminCount

**Severity:** LOW

`adminCount=1` but no privileged membership. Usually means the account was removed from a protected
group, and the leftover ACL protection can still grant unexpected rights.

---

## Policy

### ADS301 — No or weak lockout

**Severity:** HIGH when the threshold is 0, MEDIUM when above 10.

Without lockout, password spraying runs indefinitely without triggering anything.

---

### ADS302 — Weak minimum password length

**Severity:** HIGH below 8, MEDIUM below 12.

Length dominates complexity. Short passwords fall to offline cracking in hours regardless of
character-class rules.

---

## Permissions

### ADS401 — DCSync rights to a non-privileged principal

**Severity:** CRITICAL · **Attack:** T1003.006

`Replicating Directory Changes All` is enough to request password hashes for every account,
including `krbtgt` — which means forging golden tickets.

Privileged trustees are skipped: Domain Admins already has this, so it is not a finding.

---

### ADS402 — Dangerous permission on a privileged object

**Severity:** HIGH · **Attack:** T1222.001

`GenericAll`, `WriteDacl`, `WriteOwner` or `ForceChangePassword` held by a non-privileged principal
on a privileged object. A direct path to taking that object over.

---

## Scoring weights

| Severity | Weight |
|---|---|
| CRITICAL | 25 |
| HIGH | 10 |
| MEDIUM | 4 |
| LOW | 1 |

`score = max(0, 100 − Σ weights)`. The weights are blunt on purpose: a domain with three critical
findings should read as failing, and a published number can be argued with.
