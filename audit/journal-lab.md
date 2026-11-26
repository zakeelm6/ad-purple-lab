# Lab logbook — AD Purple Team

> One entry per session. Notes what was done, the key commands, what was found, what blocked.
> This logbook is the raw material for the [audit report](audit-report.md) and the writeup.
> (Lab credentials have been redacted in this public version.)

## Template
```
## YYYY-MM-DD — <step / topic>
**Session goal:** …
**Done:**
- …
**Key commands:**
- `…`
**Found (findings):**
- [weakness] … → to report in the audit report
**Blocked / to resume:**
- …
```

---

## 2026-09-29 — Project kickoff
**Session goal:** frame the project, choose the lab environment.
**Done:**
- Project workspace created (README, logbook, report skeleton).
**Decided:**
- Hypervisor = **KVM** → GOAD dropped (no KVM provider). Environment = **vulnerable-AD on KVM** (1 DC).
- Resources checked: 30 GB RAM, 120 GB free disk, VT-x OK.
- Setup guide written: [../setup/SETUP-KVM.md](../setup/SETUP-KVM.md). Script: `vulnad.ps1` (wazehell, already cloned).
**To resume:**
- Download the Windows Server 2022 eval ISO, create the VM in virt-manager (5 GB/2 vCPU/60 GB, `default` network), install + promote DC, run `Invoke-VulnAD`, then recon from Kali.

## 2026-10-01 — Lab built + first attack phase
**Goal:** DC up (vulnerable-AD on KVM), obtain first domain access.
**Environment:** DC01 / sevenkingdoms.local / 192.168.122.50; attacker = Kali 192.168.122.1.
**Done / proven:**
- Anonymous SMB enum (rid-brute) **blocked** (`RestrictAnonymous`) + anonymous LDAP **blocked** (bind required) → positive finding.
- Assume-breach: list of the 103 accounts retrieved from the DC (`Get-ADUser`).
- Password spray `Changeme123!` → **negative** (not the default pw here).
- **AS-REP roasting** (T1558.004): `isadora.laurena` without pre-auth → hash retrieved → **cracked with rockyou**.
- Authenticated enum (isadora) → **Password in Description** (T1552.001):
  - `ki.emmi : <REDACTED>`
  - `mitzi.maressa : <REDACTED>`
  - `neely.kippie : <REDACTED>` (all 3 validated)
- Spotted `carina.brinna` and `dolli.noell` = **"Replication Account"** → **DCSync** (T1003.006) leads to confirm.
- Full spray: `lodovico.ronnie` and `brita.dawn` → `STATUS_PASSWORD_MUST_CHANGE` = **pw `Changeme123!` correct** (DefaultPassword, must-change accounts). → F-05.
- `impacket-changepasswd` on a must-change account → changes the pw via a **null session** (kpasswd/SAMR, no full logon). `lodovico.ronnie` → **<REDACTED>** ✅ (do the same for `brita.dawn`).
- Note: `nxc --change-password` does not exist in this netexec version → use impacket-changepasswd.

### Tool created: adpath.py
A **generic** offline BloodHound analyzer (folder or zip, RID-based, quick wins + paths + Mermaid/JSON).
Verdict on this lab: our 6 accounts **don't path**; pivots to compromise = members of `PROJECT MANAGEMENT`
(→ DnsAdmins → DC SYSTEM) or `carina.brinna`/`dolli.noell` (→ DCSync). Nested groups `ACCOUNTING`/`SALES`
→ PROJECT MANAGEMENT.

## 2026-10-03 — Kerberoast + pivot search
- **Kerberoast** of the service accounts: `http_svc$`/`exchange_svc$`/`mssql_svc$` (etype 18 AES256, hashcat mode **19700**). `http_svc` cracked (F-06). These accounts don't escalate (no group, no ACL).
- `bloodyAD get writable` on the 6 accounts: only **default** rights (write self + `CREATE_CHILD` on DNS zones = ADIDNS possible, F-09). No ACL right on a pivot.
- `--pass-pol`: **Account Lockout Threshold = None**, min length 4, complexity OFF (F-07) -> unlimited spray/brute.
- Common-pw spray + reuse: nothing. Targeted top2k brute on the 14 pivot accounts (PROJECT MANAGEMENT/ACCOUNTING/SALES + carina/dolli) in progress.
- Remaining pivots to finish the chain: DnsAdmins (rochette.biddy / PROJECT MANAGEMENT -> DC SYSTEM, F-08) or DCSync (carina/dolli, F-03). No ACL bridge from our accounts.

## 2026-10-03 (cont.) — Full compromise (DCSync)
- Credential path to the pivots exhausted (no ACL bridge, strong random passwords, top10k brute negative).
- **Assume-breach demo** (lab owner): reset `carina.brinna`'s pw (DCSync account, F-03) -> `impacket-secretsdump -just-dc` -> **full NTDS dump** (all NT hashes + Kerberos keys).
- `Administrator` hash obtained -> **Pass-the-Hash** -> Domain Admin / SYSTEM on DC01. Chain complete.
- `krbtgt` hash retrieved -> Golden Ticket possible (persistence).
- For the published writeup: **redact all hashes and passwords**.
- Next phase: **hardening** (F-01 to F-09) + PingCastle/Purple Knight (before/after score).

### Compromised accounts (up to date)
| Account | Password | Via |
|---------|----------|-----|
| isadora.laurena | `<REDACTED>` | AS-REP + rockyou |
| ki.emmi | `<REDACTED>` | desc |
| mitzi.maressa | `<REDACTED>` | desc |
| neely.kippie | `<REDACTED>` | desc |
| lodovico.ronnie | `<REDACTED>` | must-change reset |
| brita.dawn | `<REDACTED>` (to do) | must-change reset |
- Kerberoasting: **no SPN** (No entries).
- BloodHound collection done — to analyze in the UI.
**Blocked / to resume:**
- `KRB_AP_ERR_SKEW` (clock skew) on the collection → **sync the Kali clock to the DC** before Kerberos ops: `sudo ntpdate 192.168.122.50` (or `sudo rdate -n 192.168.122.50`).
- Import the zip into **BloodHound** → paths from *Owned* accounts (isadora, ki.emmi, mitzi.maressa, neely.kippie) to the replication accounts → **DCSync** → `secretsdump`.

## 2026-10-10 - Step 2: baseline scan (BEFORE hardening)
**Goal:** freeze the reference scores (PingCastle / Purple Knight / DSInternals) before applying hardening, to quantify the delta in §4 of the report.
**Runbook followed:** [scan-baseline.md](scan-baseline.md) (ordered procedure + result tables).
**Done:**
- [ ] PingCastle: `--healthcheck --server sevenkingdoms.local` → HTML in `results/`. Overall score + 4 categories recorded.
- [ ] Purple Knight: AD Security Indicators scan → export in `results/`. Overall % score + failed indicators recorded.
- [ ] DSInternals: `Test-PasswordQuality -WeakPasswordsFile rockyou.txt` → `WeakPassword` / `DuplicatePasswordGroups` recorded.
- [ ] BEFORE numbers reported in §4 of the [report](audit-report.md) and in [scan-baseline.md](scan-baseline.md) §5.
**Finding↔indicator correlation:** see the §4 table of scan-baseline.md (F-01/03/04/06/07 expected in the tools; F-02/05/09 proven by the attack, poorly covered by scanners).

### Baseline results (recorded 2026-10-10)
- **PingCastle KO on the VM**: 4.x builds require CET (absent on KVM, `DOTNET_CETCompat=0` insufficient); .NET Framework build 3.3.0.1 **expired** (`unsupported since 2026-01-31`). → switch to **native PowerShell baseline + DSInternals** (see [scan-baseline.md](scan-baseline.md) §1bis).
- BEFORE measurements: F-01 = **1** (isadora), F-02 = **5**, F-03 = **2** (carina.brinna, dolli.noell), F-04 = **MinLen 4 / complexity OFF**, F-07 = **lockout 0**, F-08 = **DnsAdmins 2**. DSInternals: 1 dictionary pw (isadora), none on LM/reversible/reuse/AES.
- **New DSInternals findings → F-10**: `Administrator` delegable (sensitive flag absent, not in Protected Users) + password never expires. Added to the [report](audit-report.md).
- **F-06 to confirm**: the native SPN filter returned empty (multivalued quirk); `(servicePrincipalName=*)` query re-run to determine whether http_svc/exchange_svc/mssql_svc are gMSA/computer (affects severity).

## 2026-10-12 - Purple Knight Community 5.1 (BEFORE baseline scan)
- Tool already present on DC01, files unblocked (`Unblock-File`, mark-of-the-web) before it could run.
- AD Security Indicators scan ran successfully (12 sec, 146 indicators evaluated).
- **Result: overall score 79% (C-)**, 18 IOEs found (3 critical), 128 passed, 1 failed to run (LDAP channel binding), 6 not relevant (no Entra ID/Okta).
- Categories: AD Delegation 91%, Account Security 91%, AD Infrastructure 96%, Group Policy 100%, Kerberos 98%.
- **3 critical IOEs**: remote Print Spooler on the DC (**new: F-11**), non-DC principal with DCSync rights (cross-checks F-03), privileged user with weak pw policy (cross-checks F-04/F-10).
- **New secondary finding: F-12** LDAP signing not required on the DCs (+ channel binding to reconfirm, the indicator failed to run in Community edition).
- Report (36 MB) brought back from the DC via `impacket-smbclient` (SMB, `C$` share) → `results/purpleknight-before.pdf`.
- Audit report updated: §1 (12 findings, 3 critical), §3 (F-11/F-12 table added), §4 (Purple Knight numbers), detailed F-11/F-12 cards, roadmap (wave 3bis). Hardening plan: F-11 (disable Spooler) and F-12 (LDAP signing/channel binding) commands added.

## 2026-10-12 (cont.) - PingCastle unblocked + full baseline scan
- **CET unblock**: VM moved to CPU `host-passthrough`/`migratable=off` (libvirt XML edited via `virsh define`), then CET features explicitly forced (`cet-ss`, `cet-ibt`, `vmx-exit-save-cet`, `vmx-entry-load-cet`) after a first failure with `migratable='on'`.
- CET error persisted → diagnosis: Windows Server 2022 build too old (`20348.558`, RTM 2022). **Full Windows Update launched** (`PSWindowsUpdate` module, TLS1.2 fix needed as for PingCastle): 4 updates incl. a **26 GB** cumulative update. Auto reboot.
- First test right after reboot → still blocked (service still finalizing). **Second attempt a few minutes later → success.** PingCastle 4.0.0.20 fully functional, full scan in ~3 seconds.
- **PingCastle result (337 objects, MaturityLevel 2)**: overall score **70/100** (0=best). Stale Objects 45, Privileged Accounts 50, Trusts 0, Anomalies 70.
- **Triple independent confirmation** (attack + Purple Knight + PingCastle) for F-01 (`S-NoPreAuth`), F-09 (`A-DnsZoneAUCreateChild`), F-11 (`A-DC-Spooler`).
- **2 new findings** (heaviest rules after the critical ones, 15 pts each): **F-13** NTLMv1/LM allowed (`S-OldNtlm`) and **F-14** LAPS not installed (`A-LAPS-Not-Installed`).
- Export brought back: `results/pingcastle-before.xml` (via SMB, remote execution by `impacket-wmiexec`).
- Audit report updated: §1 (14 findings, 3 critical, 8 high), §3 (F-13/F-14 added), §4 (real PingCastle table), detailed F-13/F-14 cards, roadmap (wave 3ter for LAPS). Hardening plan: F-13 (LmCompatibilityLevel) and F-14 (LAPS) commands added. `scan-baseline.md` §1 rewritten (the "double wall" is resolved, no longer "abandoned").

## 2026-10-13 - Full hardening (waves 1 to 3ter) + final AFTER re-scan
**Hardening applied** (F-01 to F-14, mostly in an interactive PowerShell session, a few remote fixes via
`impacket-wmiexec`/`impacket-smbclient` over Kerberos):
- F-01 (pre-auth), F-02 (descriptions, via `-Clear` after `-Description ''` failed), F-03 (DCSync removal,
  `dolli.noell` was the only one with a direct ACE — `carina.brinna` absent from the ACLs, nuance added to the report),
  F-05 (reset `lodovico.ronnie`/`brita.dawn`), F-07 (lockout), F-08 (DnsAdmins emptied), F-10 (Protected Users
  + non-delegable + pw expiry), F-11 (Spooler disabled), demo gMSA created.
- **F-06 reconfirmed healthy**: a fresh `GetUserSPNs` → "No entries found!" (MSAs are never returned by this
  tool, which targets `objectClass=user`). The crack in the attack journal could not have come from these
  accounts — report concern cleared.
- **New gaps detected** by the intermediate Purple Knight scan (95%) and handled: RC4/DES (Kerberos Parameters
  registry), Schema Admins emptied, Pre-Windows 2000 Compatible Access (removed `Authenticated Users` via its
  SID `S-1-5-11`, the name didn't resolve to a classic AD object), isadora.laurena (weak pw never reset in
  Wave 1, fixed after the DSInternals re-scan).
- F-09 (ADIDNS): `dsacls` on `DomainDnsZones` applied, partial status (see note below).
- F-14 (LAPS): decision **not** to deploy on a machine (1-DC topology, no relevant target); only
  `Update-LapsADSchema` was run (the following commands targeting a non-existent OU failed) → unexpected side
  effect on the PingCastle score (see below).
- **F-12/F-13 incident**: direct registry fix (`LDAPServerIntegrity`, `LmCompatibilityLevel`) insufficient —
  the vulnerable-AD lab seeds these values **via the "Default Domain Controllers Policy" GPO** (`GptTmpl.inf`
  in SYSVOL), which wins at the next cycle. Diagnosed via the PingCastle `S-OldNtlm` rule's own help text
  ("if no GPO defines..."). Fixed by editing the `GptTmpl.inf` directly (adding `LmCompatibilityLevel=4,5`,
  correcting `LDAPServerIntegrity=4,1`→`4,2`), bumping the GPO version (`GPT.INI` + AD `versionNumber`
  attribute) and running `gpupdate /force`.
- **F-10 side effect → SMB/NTLM block**: putting `Administrator` in `Protected Users` blocks NTLM for that
  account (by design). Remote access switched to **Kerberos** (`kinit` + a temporary `krb5.conf` pointing at
  `SEVENKINGDOMS.LOCAL`, without touching the system `/etc/krb5.conf`). Several clock resyncs (`ntpdate`)
  needed throughout the session (recurring Kerberos clock skew).

**Final re-scan (2026-10-13):**
- Native PowerShell baseline + DSInternals: **100% clean**, all counters at target.
- **PingCastle: 70 → 35/100** (Stale 45→25, Privileged 50→10, Trusts 0→0, Anomalies 70→35). Residual:
  AD backup (15), DC audit (10, out of scope/SOC project), per-account AES (10, fix applied at DC level only),
  machine-join quota (10), Recycle Bin (10), Hardened Paths (5), subnet (5), DC redundancy (5).
- **Purple Knight: 79% (C-) → 97% (B+)**, 18→8 IOEs, **3→0 critical IOE**. Residual: SPN/UPN self-write
  (accepted risk, default schema behavior), 4 "hardening artifact" items (recent GPO/group changes, created
  gMSA — not real regressions).
- **F-09 to recheck**: `A-DnsZoneAUCreateChild` still flagged by PingCastle despite the `dsacls` fix on
  `DomainDnsZones` — hypothesis: `ForestDnsZones` untouched, to test in the next iteration.
- **F-14 nuance**: `A-LAPS-Not-Installed` disappeared from the PingCastle scan despite no real application
  (schema extended but no machine uses LAPS) — not to be read as "LAPS deployed".

**Documentation updated**: `audit-report.md` (§1, §3 statuses, §4 full delta, annotated F-09/F-14 cards,
new "SPN/UPN residual risk" card, rewritten conclusion), `scan-baseline.md` (full §5 BEFORE/AFTER for the
4 tools + "PingCastle vs Purple Knight cross-comparison" section), `hardening-plan.md` (F-14 note).

## 2026-10-13 (cont.) - PingCastle residual iteration (F-09/AES/Recycle Bin)
- **AD Recycle Bin enabled** (`Enable-ADOptionalFeature`) → `P-RecycleBin` (10 pts) gone, **Privileged Accounts: 10 → 0/100**.
- **Mass AES fix**: `Set-ADUser`/`Set-ADComputer -Replace @{"msDS-SupportedEncryptionTypes"=24}` on the 103 user accounts + all computers. Verified set correctly in AD (confirmed on `isadora.laurena` and `DC01$`), but **`S-AesNotEnabled` still flagged at 101 by PingCastle** — the rule likely tests a criterion different from the declared attribute (observed Kerberos usage?). Real fix but not recognized by the tool.
- **F-09 on `ForestDnsZones`**: `dsacls` attempt → object non-existent (the `sevenkingdoms.local` zone is not stored there, only `_msdcs` is by default). Confirms the `DomainDnsZones` fix already done was the right place. The residual `A-DnsZoneAUCreateChild` (0 pt, no score impact) remains unexplained.
- **Final PingCastle result**: Overall **35/100** (unchanged, now capped by Anomalies=35), Stale Objects 25, **Privileged Accounts 0** ✅, Trusts 0, Anomalies 35. The remaining Anomalies components (backup, DC audit, 1-DC redundancy) are out of reach of a quick fix on this lab.
- Documentation updated: `scan-baseline.md` ("residual iteration" table), `audit-report.md` §4.
- Exports: `results/pingcastle-after.xml`.
