# Runbook - Baseline scan (BEFORE hardening)

> Goal: freeze the reference scores **before** applying hardening, so the delta can be quantified in
> §4 of the [report](audit-report.md). This runbook is replayed **identically** after hardening
> (AFTER section).
> Everything runs on **DC01** in an **Administrator** session (unless noted). Disposable lab.

---

## 0. Preparation

PowerShell commands to run on **DC01** (Administrator session):

```powershell
# Output folder
mkdir C:\audit ; cd C:\audit
# TLS 1.2 for downloads (useful on PowerShell 5.1)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# PingCastle 3.3.0.1 = .NET Framework build (light, ~5 MB). PREFER it in a VM:
# the 4.x builds are self-contained and require CET (absent on KVM -> "doesn't fully support CET").
Invoke-WebRequest -UseBasicParsing `
  -Uri "https://github.com/netwrix/pingcastle/releases/download/3.3.0.1/PingCastle_3.3.0.1.zip" `
  -OutFile C:\audit\PingCastle33.zip
Expand-Archive C:\audit\PingCastle33.zip -DestinationPath C:\audit\pc33 -Force   # PingCastle.exe in C:\audit\pc33

# DSInternals (PowerShell module)
Install-Module DSInternals -Scope CurrentUser -Force ; Import-Module DSInternals

# rockyou.txt for DSInternals (or copy it from Kali)
Invoke-WebRequest -UseBasicParsing `
  -Uri "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt" `
  -OutFile C:\audit\rockyou.txt
```

- [ ] **Purple Knight** (Semperis, free): no free CLI version, it is a **GUI** tool. Download it from purple-knight.com (registration required), copy it to DC01 (or a domain member), then run it (see §2).
- [ ] If part is launched from Kali: clock synced to the DC (`sudo ntpdate 192.168.122.50`) to avoid `KRB_AP_ERR_SKEW`.

> The 3 tools cover different angles: PingCastle (risk score per category), Purple Knight (detailed
> exposure indicators), DSInternals (real password quality). Running all three makes the "before/after"
> defensible.

---

## 1. PingCastle

```powershell
cd C:\audit\pc33
.\PingCastle.exe --healthcheck --server sevenkingdoms.local
# rename the output for the repo (BEFORE convention)
Copy-Item .\ad_hc_sevenkingdoms.local.html C:\audit\pingcastle-before.html
```

- Output: `ad_hc_sevenkingdoms.local.html` (+ `.xml`) in `C:\audit\pc33`. Copy the HTML into `results/`.
- **To record:** the **overall score** (0 = best, 100 = worst) and the **4 sub-scores** (Stale Objects, Privileged Accounts, Trusts, Anomalies). The overall = the worst of the four.

> **PingCastle double wall on this VM (observed 2026-10-10), resolved 2026-10-12.**
> 1. The **4.x** builds are self-contained and require **CET**, which KVM did not expose by default
>    (`Your Windows doesn't fully support CET`). `$env:DOTNET_CETCompat=0` **is not enough**
>    (the launcher checks CET before reading the variable).
> 2. The **.NET Framework** builds old enough to run are **expired** (PingCastle auto-disables ~1 year
>    after the build: 3.3.0.1 = `unsupported since 2026-01-31`).
>
> **Unblock (2026-10-12):** CPU in `host-passthrough`/`migratable=off` + explicit CET features
> (`cet-ss`, `cet-ibt`, `vmx-exit-save-cet`, `vmx-entry-load-cet`) + **fully updated Windows**
> (26 GB cumulative update, build `20348.558` -> `20348.587`). The first attempt after reboot still
> failed (service still finalizing right after restart); a second attempt a few minutes later
> **succeeded**: full scan in ~3 seconds, report generated. PingCastle 4.0.0.20 is therefore
> **fully functional** on this VM since that date — see real results in §5.

### 1bis. Native PowerShell baseline (VM-proof, no CET, measures the findings)

To replay identically after hardening. The counters must drop to 0 (or the policy must harden).

```powershell
Import-Module ActiveDirectory
$root = (Get-ADDomain).DistinguishedName

"=== F-01 accounts without pre-auth (AS-REP) ==="
(Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true').Count

"=== F-06 accounts with an SPN (kerberoastable) ==="
(Get-ADUser -Filter 'ServicePrincipalName -like "*"').Count

"=== F-02 cleartext pw in description ==="
(Get-ADUser -Filter * -Properties Description | Where-Object { $_.Description -match 'pass|pwd|password' }).Count

"=== F-04 password policy ==="
Get-ADDefaultDomainPasswordPolicy | Select MinPasswordLength, ComplexityEnabled, PasswordHistoryCount

"=== F-07 lockout ==="
Get-ADDefaultDomainPasswordPolicy | Select LockoutThreshold, LockoutDuration, LockoutObservationWindow

"=== F-08 DnsAdmins members ==="
Get-ADGroupMember 'DnsAdmins' | Select Name

"=== F-03 accounts with replication rights (DCSync) ==="
(Get-Acl "AD:$root").Access |
  Where-Object { $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } |
  Select IdentityReference, ActiveDirectoryRights | Format-Table -Auto
```

### 1ter. (Optional) Enable PingCastle 4.x via host-passthrough

Host = i7-13800H (CET present), so we can expose CET to the VM and run the 4.x build.

On the Kali host:

```bash
sudo virsh list --all                 # VM name
sudo virsh shutdown <vm>
sudo virsh edit <vm>
#   replace the <cpu ...> block with:
#   <cpu mode='host-passthrough' check='none' migratable='off'/>
sudo virsh start <vm>
```

If the CET error persists after reboot, force the shadow stack feature:

```xml
<cpu mode='host-passthrough' check='none' migratable='off'>
  <feature policy='require' name='shstk'/>
</cpu>
```

Then in the VM, re-run the 4.x build (the 118 MB one):
`.\PingCastle.exe --healthcheck --server sevenkingdoms.local`, and fill in the PingCastle table in §5.

## 2. Purple Knight

- Run `PurpleKnight.exe`, select the **Active Directory Security Indicators** categories, run the scan, export the report (HTML/CSV) into `results/`.
- **To record:** the **overall score (%)** (higher = better) and the **number of failed indicators**, ideally broken down by category (Kerberos Security, Account Security, AD Delegation, Group Policy...).

## 3. DSInternals (password quality)

```powershell
Install-Module DSInternals -Scope CurrentUser -Force ; Import-Module DSInternals
Get-ADReplAccount -All -Server DC01 |
  Test-PasswordQuality -WeakPasswordsFile C:\audit\rockyou.txt |
  Tee-Object C:\audit\dsinternals-avant.txt
```

- Requires replication rights (Domain Admin session).
- **To record:** number of accounts in `WeakPassword`, number of `DuplicatePasswordGroups`, and where
  relevant `ClearTextPassword`, `PasswordNeverExpires`, `PasswordNotRequired`.

---

## 3bis. Bring the exports back to the repo (from Kali)

Retrieve the exports generated on DC01 (`C:\audit`):

```bash
# option A: scp (if OpenSSH Server is installed on DC01)
scp Administrator@192.168.122.50:C:/audit/pingcastle-before.html results/
scp Administrator@192.168.122.50:C:/audit/dsinternals-avant.txt  results/

# option B: via SMB (impacket)
impacket-smbclient sevenkingdoms.local/Administrator@192.168.122.50
#   smb> use C$
#   smb> cd audit
#   smb> get pingcastle-before.html
#   smb> get dsinternals-avant.txt
```

Also drop the **Purple Knight** export (generated in §2) into `results/` (`purpleknight-before.*`).

---

## 4. Correlate findings to expected indicators

To verify the tools "see" what the attack proved. Indicative confidence, to confirm in the real report.

| Finding | Expected indicator (PingCastle / Purple Knight) | Confidence |
|---------|--------------------------------------------------|------------|
| F-01 AS-REP (no pre-auth) | PingCastle Anomalies "accounts DONT_REQ_PREAUTH" · PK "Users with pre-auth disabled" | high |
| F-03 non-DC DCSync | PingCastle Privileged "accounts allowed to replicate" · PK "Non-privileged users with DCSync" | high |
| F-04 weak pw policy | PingCastle "Min password length" · PK "Weak password policy" | high |
| F-06 Kerberoastable | PingCastle "accounts with SPN / Kerberoastable" · PK "Kerberoastable accounts" | high |
| F-07 no lockout | PingCastle "Lockout threshold = 0" · PK "Account lockout not configured" | high |
| F-02 cleartext pw (description) | DSInternals mainly; poorly covered by PingCastle/PK by default | medium |
| F-05 default must-change pw | DSInternals `WeakPassword` (if `Changeme123!` in rockyou) | medium |
| F-08 DnsAdmins not empty | PingCastle/PK may note it under privileged groups; otherwise manual | medium |
| F-09 ADIDNS CREATE_CHILD | generally not flagged by these tools; manual finding (bloodyAD) | low |

> For F-02 / F-05 / F-09, if the tools don't surface them it's not an audit blind spot: they are
> already proven by the attack and documented. The re-scan is mainly to quantify F-01/03/04/06/07.

**Confirmed afterward (2026-10-12), after actually running the 2 tools:** predictions broadly correct.
F-01 and F-09 confirmed by PingCastle (contrary to the "low" prediction for F-09: the rule
`A-DnsZoneAUCreateChild` does exist). F-11 (new) confirmed by both tools independently (Purple Knight AND
PingCastle `A-DC-Spooler`) — the strongest confidence in the report. F-03/F-04/F-07 confirmed on the
Purple Knight side (critical IOEs) but not found as dedicated PingCastle rules in this output (non-DC
DCSync accounts and the pw policy are covered differently by PingCastle, via the aggregated Trust=0 and
Privileged Accounts=50 scores rather than a named rule). F-02/F-05 remain uncovered by the automatic
scanners, as expected — only DSInternals and the attack prove them.

---

## 5. Baseline results

### Native baseline (PowerShell, §1bis) - the retained method

BEFORE measurements taken on 2026-10-10.

| Measure | BEFORE (2026-10-10) | AFTER (2026-10-13) |
|---------|---------------------|--------------------|
| F-01 accounts without pre-auth | **1** (isadora.laurena) | **0** ✅ |
| F-06 service accounts | 3 MSA (http/exchange/mssql_svc), 0 kerberoastable user | **unchanged, confirmed healthy** (`GetUserSPNs` reconfirmed: "No entries found!") ✅ |
| F-02 descriptions with pw | **5** | **0** ✅ |
| F-04 min length / complexity | **4 / OFF** (history 24) | **14 / ON** (history 24) ✅ |
| F-07 lockout threshold | **0 (disabled)** | **10** (duration/window 15 min) ✅ |
| F-08 DnsAdmins members | **2** | **0** ✅ |
| F-03 DCSync accounts off-DC | **2** (carina.brinna, dolli.noell) | **0** (only legitimate DC/Enterprise Admins entries remain) ✅ |
| DSInternals: pw in dictionary | **1** (isadora) | **0** ✅ |

Full §1bis script replayed identically on 2026-10-13: all counters at 0, policy at target. **Native baseline + DSInternals 100% clean.**

**Additional findings detected by DSInternals (2026-10-10), AFTER status (2026-10-13):**
- **F-10**: `Administrator` was delegable (flag absent, not in Protected Users) -> **fixed**: `AccountNotDelegated=$true`, added to Protected Users, `PasswordNeverExpires=$false`. DSInternals re-scan: no non-empty category left (reversible encryption, LM hash, empty pw, reuse, missing AES, delegation, expiry — all zero). ✅
- **Attribution correction (F-03)**: when removing the DCSync rights, only `dolli.noell` had a direct ACE on the domain object; `carina.brinna` had none found (`Domain Users` only). See the note in `audit-report.md` F-03.

### PingCastle 4.0.0.20

BEFORE: 2026-10-12 (337 objects, MaturityLevel 2), `results/pingcastle-before.xml`.
AFTER: 2026-10-13, after full application of waves 1 to 3ter + GPO fixes (see note below),
`results/pingcastle-after.xml`/`.pdf`.

| Score (0 = better, 100 = worse) | BEFORE | AFTER (1st pass) | AFTER (residual iteration) | Total delta |
|---------------------------------|--------|------------------|----------------------------|-------------|
| **Overall** | **70** | **35** | **35** | **-35 (-50%)** |
| Stale Objects | 45 | 25 | 25 | -20 |
| Privileged Accounts | 50 | 10 | **0** | **-50** |
| Trusts | 0 | 0 | 0 | = |
| Anomalies | 70 | 35 | 35 | -35 |

**Residual iteration (2026-10-13, afterward):** AD Recycle Bin enabled (`Enable-ADOptionalFeature`) →
`P-RecycleBin` (10 pts) gone, Privileged Accounts drops to **0/100**. Mass AES fix applied
(`Set-ADUser`/`Set-ADComputer -Replace @{"msDS-SupportedEncryptionTypes"=24}` on the 103 user accounts +
all computers) and **verified set in AD** (`msDS-SupportedEncryptionTypes=24` confirmed on a test account
and on `DC01$`), but `S-AesNotEnabled` is still flagged at 101 by PingCastle — the rule likely tests a
different criterion from the declared attribute (e.g. Kerberos usage observed in practice). F-09 attempt
on `ForestDnsZones`: non-existent object (the `sevenkingdoms.local` zone is not stored there, only
`_msdcs` is by default) — confirms the `DomainDnsZones` fix already done was the right place; the residual
`A-DnsZoneAUCreateChild` (0 pt) therefore remains unexplained but with no score impact. The **overall
score no longer moves (35)** because it is now capped by **Anomalies (35 pts)**, whose remaining components
(backup, DC audit, 1-DC redundancy) are out of reach of a quick fix on this lab.

**Fixed rules (gone between BEFORE and AFTER):**

| Rule | Category | Points | Detail | Status |
|------|----------|--------|--------|--------|
| P-Delegated | Privileged Accounts | 20 | Admin accounts without the "cannot be delegated" flag | ✅ Fixed (F-10) |
| A-LAPS-Not-Installed | Anomalies | 15 | LAPS not installed | ✅ Gone — **nuance**: the LAPS schema was extended (`Update-LapsADSchema`, the only Wave 3ter step that ran before failing on the target OU); PingCastle detects the schema's presence, not a real deployment (no member machine uses LAPS in this 1-DC lab). See F-14 in the report. |
| S-OldNtlm | Stale Objects | 15 | NTLMv1/LM allowed | ✅ Fixed (F-13) — needs a **reboot** for the LSA to apply, and a real **GPO** application (not just the registry key: see incident below) |
| P-SchemaAdmin | Privileged Accounts | 10 | Schema Admins not empty | ✅ Fixed |
| P-ProtectedUsers | Privileged Accounts | 10 | Admins outside Protected Users | ✅ Fixed (F-10) |
| A-MinPwdLen | Anomalies | 10 | Password length < 8 possible | ✅ Fixed (F-04) |
| A-DC-Spooler | Anomalies | 10 | Remote Print Spooler | ✅ Fixed (F-11) |
| S-NoPreAuth | Stale Objects | 5 | Kerberos pre-auth disabled | ✅ Fixed (F-01) |

**Rules still present AFTER (residual, not in scope F-01→F-14 or accepted):**

| Rule | Category | Points | Detail |
|------|----------|--------|--------|
| A-BackupMetadata | Anomalies | 15 | Last AD backup: 12 days — not actionable on a lab with no backup policy |
| A-AuditDC | Anomalies | 10 | Incomplete DC audit policy — out of scope (handled by the SOC project) |
| S-AesNotEnabled | Stale Objects | 10 | 101 accounts without AES (was 102) — the RC4/DES fix applied (`SupportedEncryptionTypes` Kerberos) acts at DC level, not per account; a real fix would need a mass `Set-ADUser -Replace @{"msDS-SupportedEncryptionTypes"=24}`, out of scope of this pass |
| S-ADRegistration | Stale Objects | 10 | Machine-join quota (10) still active — untreated |
| A-HardenedPaths | Anomalies | 5 | Hardened UNC Paths weakened — untreated |
| S-DC-SubnetMissing | Stale Objects | 5 | Incomplete subnet declaration — minor housekeeping |
| A-NotEnoughDC | Anomalies | 5 | Only 1 DC — inherent to the lab topology, not "fixable" without a 2nd DC |
| A-DnsZoneAUCreateChild | Anomalies | 0 (flagged) | Still flagged despite the `dsacls` fix (F-09) — **to recheck**, PingCastle may test a different path (ForestDnsZones untouched, or a distinct detection criterion) |

**Notable incident — why the registry-only fix wasn't enough for F-12/F-13:**
The vulnerable-AD lab intentionally seeds insecure values **via the "Default Domain Controllers Policy" GPO**
(`GptTmpl.inf` in SYSVOL), not only in local config. A first F-12 fix (registry key `LDAPServerIntegrity=2`)
took effect locally, but PingCastle kept flagging `S-OldNtlm` because NTLM was only fixed at the registry
level, not the GPO — and its help text confirms it explicitly ("if no GPO defines the LAN Manager
Authentication Level, the DC falls back to the non-secure default"). Fix: directly editing the GPO's
`GptTmpl.inf` (adding `LmCompatibilityLevel=4,5`, correcting `LDAPServerIntegrity=4,1`→`4,2`), a GPO version
bump (`GPT.INI` + the `versionNumber` attribute on the AD object), then `gpupdate /force`.
**Methodological lesson:** on a lab/environment that seeds security GPOs, always check the Default Domain
(Controllers) Policy's `GptTmpl.inf` in addition to the local registry before concluding that a hardening
step failed.

→ Strong cross-confirmation: F-01, F-09(partial), F-11 cross-checked by the attack + Purple Knight +
PingCastle. F-13/F-14 added only by PingCastle.

### Purple Knight

BEFORE: 2026-10-12. AFTER: 2026-10-13 (final scan, after all waves),
`results/purpleknight-after.pdf`. Community edition 5.1.2608.5001 both times.

| Measure | BEFORE | AFTER | Delta |
|---------|--------|-------|-------|
| **Overall score** | **79% (C-)** | **97% (B+)** | **+18 points** |
| Indicators evaluated | 146 (128 passed, 6 not relevant, 1 failed) | 146 (138 passed, 5 not relevant, 2 failed) | |
| IOEs found (total) | **18** | **8** | **-10** |
| Critical IOEs | **3** | **0** | **-3** ✅ |

**Scores by category (BEFORE):**

| Category | Score |
|----------|-------|
| AD Delegation | 91% (B-) |
| Account Security | 91% (B-) |
| AD Infrastructure Security | 96% (B+) |
| Group Policy Security | 100% (A+) |
| Kerberos Security | 98% (A-) |
| Hybrid | N/A (no Entra ID/Okta in this lab) |

**Critical IOEs BEFORE (3), all fixed AFTER:**
1. Domain controller with Print Spooler service remotely accessible → **F-11, fixed** (became "Failed to run" AFTER: the disabled service prevents the test, consistent with the fix)
2. Non-default principal with DCSync rights on the domain → **F-03, fixed** (gone)
3. Privileged user with weak password policy → **F-04/F-10, fixed** (gone)

**Additional IOEs BEFORE (High/Medium) and their AFTER status:**
- DC supporting RC4/DES → **fixed**, gone
- LDAP signing not required on the DCs → **fixed** (via GPO, see the PingCastle incident above), gone
- Non-privileged principal able to set an SPN → **still present AFTER** (accepted residual risk, default AD schema behavior, cf. the report's F-card)
- Same for a UPN → **still present AFTER** (same reason)
- Non-privileged principal in DNS Admins (→ F-08) → **fixed**, gone
- Schema Admins not empty → **fixed**, gone
- Unprotected delegable privileged account (→ F-10) → **fixed**, gone
- Built-in Administrator account used in the last 2 weeks → **still present AFTER** (normal, it's the account used to administer throughout hardening)
- gMSA not used → **fixed**, gone (thanks to the demo `svc_http_gmsa` created in Wave 3)
- Risky "Pre-Windows 2000 Compatible Access" group → **fixed** (`Authenticated Users` removed), gone
- Account with Kerberos pre-auth disabled (→ F-01) → **fixed**, gone

**IOEs AFTER not present BEFORE (artifacts of the hardening itself, not regressions):**
- "Changes to Default Domain Policy or Default Domain Controllers Policy in the last 7 days" (Medium) — our own GPO changes
- "Privileged group membership changes in the last 7 days" (Medium) — Schema Admins emptied / Protected Users modified
- "Privileged account recently created" (Low) — the gMSA `svc_http_gmsa`
- "AD object created within the last 10 days" (Info) — same

**"Failed to run" AFTER (2, Community edition limits, not fix failures):**
- Print Spooler remotely accessible (Critical) — service disabled, the test can no longer run
- LDAP channel binding not required on DCs (High) — never runnable in Community edition, even BEFORE

### PingCastle vs Purple Knight cross-comparison

Based on the BEFORE scans of both tools (31 matched PingCastle rules / 18 Purple Knight IOEs).

**Confirmed by both tools independently (maximum confidence):**
Remote Print Spooler on the DC (F-11), Kerberos pre-auth disabled (F-01), Schema Admins not empty,
Authenticated Users can create DNS records (F-09), weak RC4/DES Kerberos encryption, permissive
machine-join quota.

**PingCastle only** (leans "infrastructure/operational hygiene"):
NTLMv1/LM allowed, LAPS absent, age of the last AD backup, AD Recycle Bin disabled, incomplete DC audit
policy (direct Detect/SOC link), insufficient DC redundancy, Hardened UNC Paths, incomplete subnet
declaration.

**Purple Knight only** (leans "concrete identity attack paths"):
LDAP signing/channel binding not required, SPN/UPN settable by non-privileged (self-write), non-privileged
DnsAdmins membership (F-08, direct detection with no observed PingCastle equivalent), risky Pre-Windows
2000 Compatible Access group, gMSA / Protected Users usage (rewards good practices), **time-based**
detection of recent changes (accounts/GPOs/groups modified in the last 7-10 days — no PingCastle
equivalent).

**Methodology:**
- Scoring: PingCastle = risk (0=better/100=worse), 4 categories, overall = the **worst** of the 4 (not an average).
  Purple Knight = posture in % + a letter, closer to a report card.
- Access: PingCastle free, no registration, scriptable CLI (ideal for CI/scheduled scans). Purple Knight
  needs an email registration, GUI-only in Community (no native automation).
- Coverage: Purple Knight also covers Entra ID/Okta natively (not tested here). PingCastle stays pure AD/Windows.
- Failed to run (High, to dig into): LDAP channel binding not required on the DCs

→ Adds an **F-11 (remote Print Spooler on the DC)** and confirms a missing point of the report: **LDAP
signing/channel binding not required**, not yet in findings F-01→F-10.

### DSInternals
| Measure | BEFORE | AFTER |
|---------|--------|-------|
| `WeakPassword` accounts | **1** (isadora.laurena, in rockyou) | **0** ✅ |
| `DuplicatePasswordGroups` | **0** (none) | **0** |
| `ClearTextPassword` / reversible encryption / LM hash / empty pw | **0** (none) | **0** |
| `PasswordNeverExpires` | **1** (`Administrator`, F-10) | **0** ✅ |
| Delegable accounts without the "sensitive" flag (outside Protected Users) | **1** (`Administrator`, F-10) | **0** ✅ |

---

## 6. Next

1. Report these BEFORE numbers in §4 of the [report](audit-report.md).
2. Apply the [hardening plan](hardening-plan.md), waves 1 to 4.
3. Replay this runbook (AFTER column), report the delta in §4.
4. Publish the sanitized writeup.

---

*Raw exports: `results/`. Paired with [hardening-plan.md](hardening-plan.md) and [audit-report.md](audit-report.md).*
