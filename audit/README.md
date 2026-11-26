# Audit & hardening — the defensive side (GRC)

After the compromise (red side), this part **closes the gaps** and **measures** the result
with two reference AD auditors: **PingCastle** and Semperis **Purple Knight**. This is what
makes the exercise genuinely purple: we don't just attack, we prove the defense works, with
numbers.

## Results at a glance

| Auditor | Before hardening | After hardening | Direction |
|---------|------------------|-----------------|-----------|
| **PingCastle** | **70 / 100** | **35 / 100** | lower = better |
| **Purple Knight** | **79 % (C-)** — 18 IOEs, 3 critical | **97 % (B+)** — 0 critical IOE | higher = better |

> Hardening **halved the PingCastle risk score** and **removed every critical** Indicator of
> Exposure flagged by Purple Knight.

### PingCastle — risk score before hardening
![PingCastle score before (70/100)](img/pingcastle-before-gauge.png)

### Purple Knight — before (79 %, C-) vs after (97 %, B+)
![Purple Knight before 79%](img/purpleknight-before-79.png)
![Purple Knight after 97%](img/purpleknight-after-97.png)

### The critical Indicators of Exposure that were remediated
![Purple Knight critical IOEs](img/purpleknight-critical-ioes.png)

### PingCastle — rule detail (example finding)
![PingCastle rule detail](img/pingcastle-rules-detail.png)

## Method

1. **Baseline scan (BEFORE)** — PingCastle + Purple Knight + native PowerShell enumeration + DSInternals, on the freshly-compromised domain. See [`scan-baseline.md`](scan-baseline.md).
2. **Hardening plan** — fixes derived from the **ANSSI "Active Directory control points"** guides and **CIS Benchmarks**, organized in waves. See [`hardening-plan.md`](hardening-plan.md).
3. **Apply + re-scan (AFTER)** — same tools, measured delta.
4. **Audit report** — 14 findings (weakness → risk → recommendation → framework control), mapped to **NIST CSF 2.0**. The GRC deliverable: [`audit-report.md`](audit-report.md).

## Contents

| File | Role |
|------|------|
| [`audit-report.md`](audit-report.md) | **The deliverable**: 14 findings, risk/recommendation, NIST CSF 2.0 mapping + before/after delta |
| [`hardening-plan.md`](hardening-plan.md) | Prioritized remediation plan (waves 1 → 3ter), ANSSI + CIS based |
| [`scan-baseline.md`](scan-baseline.md) | Scan runbook + raw PingCastle/Purple Knight/DSInternals results |
| [`journal-lab.md`](journal-lab.md) | Dated lab logbook (what was done/found, day by day) |
| [`results/`](results/) | Raw exports: PingCastle before/after XML + hardened-state PDF reports |
| [`img/`](img/) | Screenshots of the auditor dashboards (this lab, `sevenkingdoms.local`) |

## The fixes that moved the score the most

- **Service accounts** → strong passwords / gMSA (closes Kerberoasting + DCSync).
- **DONT_REQ_PREAUTH** removed → no more AS-REP Roasting.
- **Excessive ACLs** cleaned up (GenericAll paths).
- **Delegations** and privileged group memberships reviewed.
- **Password policy** hardened (length, lockout).

## Reference frameworks

**NIST CSF 2.0** (report structure) · **ANSSI — Active Directory control points** (hardening) ·
**CIS Benchmarks Windows Server** (measurable baseline) · **MITRE ATT&CK** (bridge to the red side).

> Large raw exports (including the 36 MB Purple Knight "before" PDF) are not versioned here to
> keep the repo light; the scores and findings are in the report, and the before/after PingCastle
> XML files provide the quantified proof.
