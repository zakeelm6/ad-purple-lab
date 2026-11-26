# Active Directory Security Audit Report

> Deliverable of the purple-team AD lab project. Structure aligned with NIST CSF 2.0.
> Personal training lab; no production system is involved. The creds and hashes below are from a
> disposable lab and are redacted in this published version.

---

## 1. Executive summary

The `sevenkingdoms.local` domain (1 domain controller, DC01) was audited with a purple-team approach:
offensive attack then a hardening plan. **Full domain compromise (Domain Admin on DC01) was achieved**,
mainly due to weak or exposed passwords, a permissive password policy (minimum length 4, complexity
disabled, no account lockout), and sensitive rights granted too broadly (replication / DCSync,
DnsAdmins membership).

- **BEFORE posture:** weak. 14 findings — 3 critical, 8 high, 3 medium. Confirmed by two independent scanners: Purple Knight (79%, C-, 18 IOEs incl. 3 critical) and PingCastle (70/100, 0=best, MaturityLevel 2).
- **AFTER hardening (2026-10-13):** 11 of 14 findings fixed and verified (native baseline 100% clean, DSInternals 100% clean). **PingCastle 70→35/100 (-50%)**, **Purple Knight 79%→97% (B+), 0 critical IOE** (vs 3 before). Full delta: §4.
- **Critical risks BEFORE:** DCSync rights on non-DC accounts (F-03), DnsAdmins membership exploitable to SYSTEM on the DC (F-08), Print Spooler service remotely accessible on the DC (F-11, confirmed by both scanners). **All 3 fixed and confirmed AFTER.**
- **Residual / out-of-scope risks accepted:** SPN/UPN settable by non-privileged principals (default AD schema behavior, fix judged disproportionate), no recent AD backup, incomplete DC audit policy (handled by a separate SOC project), LAPS not deployable (single-DC topology, see F-14).

## 2. Scope and methodology

- **Scope:** domain `sevenkingdoms.local`, domain controller `DC01` (192.168.122.50).
- **Environment:** vulnerable-AD (wazehell) deployed on KVM, isolated network.
- **Approach:** grey box, purple team (attack, then hardening, then re-audit).
- **Starting position:** realistic assume-breach (no account initially, first access obtained by attack).
- **Tools:** NetExec, Impacket, hashcat, bloodyAD, bloodhound-python, adpath; PingCastle, Purple Knight, DSInternals, native PowerShell baseline for the hardening audit.
- **Frameworks:** NIST CSF 2.0, CIS Benchmarks, ANSSI Active Directory guides, MITRE ATT&CK.

## 3. Findings summary

| ID | Finding | Severity | NIST function | Status |
|----|---------|----------|---------------|--------|
| F-01 | AS-REP roasting: `isadora.laurena` without Kerberos pre-auth, password cracked | High | Protect (PR.AA) | ✅ Fixed |
| F-02 | Cleartext passwords in the `description` attribute (**5 accounts**, incl. `ki.emmi`, `mitzi.maressa`, `neely.kippie`), readable by any user | High | Protect / Govern | ✅ Fixed |
| F-03 | Non-DC accounts with DCSync rights (`dolli.noell` confirmed; `carina.brinna` listed at attack time, ACE not found at hardening — see note) | Critical | Protect (PR.AA) | ✅ Fixed |
| F-04 | Weak password policy (min length 4, complexity disabled) | High | Protect / Govern | ✅ Fixed |
| F-05 | Accounts with default password `Changeme123!` (`lodovico.ronnie`, `brita.dawn`), must-change flag bypassable | High | Protect / Govern | ✅ Fixed |
| F-06 | Service accounts = MSA, automatically managed; initial concern cleared (see detailed card) | Medium | Protect (PR.AA) | ✅ Healthy (reconfirmed) |
| F-07 | No account lockout (Account Lockout Threshold = None): unlimited brute-force and spraying | High | Protect / Detect | ✅ Fixed |
| F-08 | DnsAdmins membership (`rochette.biddy`, group `PROJECT MANAGEMENT`) exploitable to SYSTEM on the DC | Critical | Protect / Govern | ✅ Fixed |
| F-09 | `CREATE_CHILD` on AD-integrated DNS zones for any authenticated user (ADIDNS) | Medium | Protect | ⚠️ Partial — see note |
| F-10 | `Administrator` delegable ("sensitive, cannot be delegated" flag absent, not in Protected Users); password never expires | Medium | Protect | ✅ Fixed |
| F-11 | Print Spooler service remotely accessible on DC01 (found by Purple Knight) | Critical | Protect | ✅ Fixed |
| F-12 | LDAP signing not required on DC01; LDAP channel binding not confirmed (Purple Knight indicator failed to run, to recheck) | High | Protect | ✅ Fixed (via GPO) |
| F-13 | NTLMv1/LM allowed (LAN Manager Authentication Level too permissive) | High | Protect | ✅ Fixed (via GPO) |
| F-14 | LAPS not installed on the domain (no local admin password rotation) | High | Protect | ⚠️ Not applicable (lab topology) |
| F+ | (positive) Anonymous SMB and LDAP enumeration refused (RestrictAnonymous, bind required) | n/a | Protect | ✅ |

**11/14 findings fixed and verified** (F-01 to F-05, F-07, F-08, F-10 to F-13), 1 healthy from the start
(F-06), 1 partially handled (F-09, ADIDNS — the fix was applied but PingCastle still flags the related rule
afterward, to recheck), 1 not applicable to this topology (F-14, LAPS).

## 4. Audit measurements (before / after hardening)

The baseline is measured by four complementary methods: **native PowerShell metrics**
(see [scan-baseline.md](scan-baseline.md)), **DSInternals**, **Purple Knight Community 5.1** and
**PingCastle 4.0.0.20**. PingCastle required a technical unblock (CET not exposed by default on the KVM
VM: CPU in `host-passthrough`/`migratable=off` + explicit CET features + a full Windows update) before it
could run (detail: [scan-baseline.md](scan-baseline.md) §1).

| Metric | BEFORE (2026-10-10) | AFTER (2026-10-13) | Target |
|--------|---------------------|--------------------|--------|
| F-01 accounts without pre-auth | 1 | **0** ✅ | 0 |
| F-02 descriptions with a password | 5 | **0** ✅ | 0 |
| F-03 DCSync accounts off-DC | 2 | **0** ✅ | 0 |
| F-04 min length / complexity | 4 / OFF | **14 / ON** ✅ | >=14 / ON |
| F-06 service accounts (MSA) | 3 MSA, 0 kerberoastable user | **0 kerberoastable user (reconfirmed)** ✅ | gMSA auto-managed |
| F-07 lockout threshold | 0 | **10** ✅ | 10 |
| F-08 DnsAdmins members | 2 | **0** ✅ | 0 superfluous |
| F-10 `Administrator` delegable | yes | **no** ✅ | no |
| DSInternals: pw in dictionary | 1 (isadora) | **0** ✅ | 0 |

Native baseline + DSInternals replayed identically on 2026-10-13: **100% of counters at target.**

**Purple Knight (BEFORE 2026-10-12 / AFTER 2026-10-13, score over 146 indicators):**

| Metric | BEFORE | AFTER | Target | Result |
|--------|--------|-------|--------|--------|
| Overall score | 79% (C-) | **97% (B+)** | ≥ 90% (A-) | ✅ Exceeded |
| IOEs found | 18 | **8** | ≤ 5 | Close (2 of the 8 remaining are artifacts of the hardening itself, see detail) |
| Critical IOEs | 3 | **0** | 0 | ✅ Met |
| AD Delegation | 91% (B-) | — | | |
| Account Security | 91% (B-) | — | | |
| AD Infrastructure Security | 96% (B+) | — | | |
| Group Policy Security | 100% (A+) | — | | |
| Kerberos Security | 98% (A-) | — | | |

Full detail (per indicator, BEFORE/AFTER): [scan-baseline.md](scan-baseline.md) §5. Raw export:
[results/purpleknight-after.pdf](results/purpleknight-after.pdf) (the 36 MB "before" PDF is not versioned to
keep the repo light; its scores are captured above).
Purple Knight cross-checks and confirms F-01, F-03, F-04/F-10, F-08, and revealed two findings not seen by
the attack (F-11, F-12). The 3 critical IOEs BEFORE are confirmed fixed AFTER (F-03, F-04/F-10, F-11).

**PingCastle (BEFORE 2026-10-12 / AFTER 2026-10-13, 337 objects, MaturityLevel 2):**

| Metric (0 = better, 100 = worse) | BEFORE | AFTER | Target | Result |
|----------------------------------|--------|-------|--------|--------|
| Overall score | 70 | **35** | ≤ 30 | Close — capped by Anomalies, see residuals |
| Stale Objects | 45 | **25** | | |
| Privileged Accounts | 50 | **0** | | ✅ Met |
| Trusts | 0 | **0** | | ✅ Met |
| Anomalies | 70 | **35** | | |

Rule detail (BEFORE/AFTER, per category): [scan-baseline.md](scan-baseline.md) §5. Raw exports:
[results/pingcastle-before.xml](results/pingcastle-before.xml) / [results/pingcastle-after.xml](results/pingcastle-after.xml)
+ [results/pingcastle-after.pdf](results/pingcastle-after.pdf).
PingCastle **independently confirms** F-01 (`S-NoPreAuth`), F-09 (`A-DnsZoneAUCreateChild`, partially — see
note F-09) and F-11 (`A-DC-Spooler`) — triple confirmation attack + Purple Knight + PingCastle on these
points. It also reveals F-13 (`S-OldNtlm`) and F-14 (`A-LAPS-Not-Installed`), both **fixed** AFTER.

**Residual iteration (2026-10-13):** AD Recycle Bin enabled → Privileged Accounts drops to **0/100**.
A mass AES fix applied to the 103 accounts (`msDS-SupportedEncryptionTypes=24`, verified set in AD) but not
recognized by the PingCastle rule `S-AesNotEnabled` (its detection criterion is probably different from the
declared attribute). The overall score now **caps at Anomalies (35 pts)**, made up of items largely out of
reach of a quick fix on this lab: age of the last AD backup (15 pts), incomplete DC audit policy (10 pts,
handled by the SOC project), Hardened UNC Paths (5 pts), insufficient DC redundancy (5 pts, inherent to the
single-DC topology — not "fixable" without adding a second DC). Residual Stale Objects: per-account AES
(10 pts, fix applied but not recognized), machine-join quota (10 pts, untreated), incomplete subnet
declaration (5 pts, minor housekeeping).

**Notable methodological incident:** a first F-12/F-13 fix via a plain registry key was not enough — the
lab seeds its insecure values **via the GPO** "Default Domain Controllers Policy" (`GptTmpl.inf`), which
overrides a local registry edit at the next Group Policy cycle. The fix was made directly in the
`GptTmpl.inf` (SYSVOL) + a GPO version bump + `gpupdate /force`. Detail: [scan-baseline.md](scan-baseline.md) §5.

## 5. Attack chain (what was performed)

Summary of the full path, from first access to Domain Admin:

1. **Recon:** DC01 identified, AD services exposed (SMB, LDAP, Kerberos, WinRM). Anonymous enumeration blocked (F+).
2. **Initial access without a password (AS-REP roasting):** `isadora.laurena` does not require Kerberos pre-auth. AS-REP hash retrieved and cracked. **F-01**.
3. **Authenticated enumeration:** BloodHound collection + adpath triage. Spotting privileged targets (DCSync, DnsAdmins accounts). Secrets found in account descriptions: `ki.emmi`, `mitzi.maressa`, `neely.kippie`. **F-02**.
4. **Kerberoasting:** service accounts `http_svc` / `exchange_svc` / `mssql_svc` (exposed SPNs), AES256 tickets cracked. **F-06**.
5. **Rights analysis:** `bloodyAD get writable` on all compromised accounts only reveals default rights (write-self + CREATE_CHILD DNS, **F-09**). No ACL bridge to a privileged account.
6. **Password policy:** no lockout (Threshold = None), min length 4, complexity disabled. **F-04**, **F-07**. Targeted brute-force of the pivot accounts carried out with no lockout risk (strong random passwords, not cracked).
7. **DCSync (impact demonstrated via simulated compromise):** the `carina.brinna` account holds the replication rights (**F-03**). Its compromise (simulated in assume-breach) allows `secretsdump -just-dc`: **full NTDS dump** (all NT hashes + Kerberos keys, including `Administrator` and `krbtgt`).
8. **Pass-the-Hash:** `Administrator`'s NT hash gives full admin access to DC01 (`nxc ... (Pwn3d!)`, code execution confirmed, identity `sevenkingdoms\administrator`). **Domain Admin reached.**
9. **Persistence (bonus):** the `krbtgt` hash allows forging a Golden Ticket.

### Detail per finding

**F-01 - AS-REP roasting**
- Proof: `impacket-GetNPUsers` returns a `$krb5asrep$` hash for `isadora.laurena`; cracked with rockyou.
- Risk: initial domain access with no starting password.
- Recommendation: enable Kerberos pre-auth on all accounts (remove `DONT_REQ_PREAUTH`).
- References: NIST PR.AA-01 · ANSSI vuln_kerberos_preauth · MITRE T1558.004.

**F-02 - Cleartext passwords in descriptions**
- Proof: `description` attribute containing `User Password <pw>` (`ki.emmi`, `mitzi.maressa`, `neely.kippie`), readable by any authenticated user.
- Risk: credential theft via a simple LDAP read.
- Recommendation: purge descriptions, forbid storing secrets in attributes, audit regularly.
- References: NIST PR.AA / GV · CIS · MITRE T1552.001.

**F-03 - DCSync rights on non-DC accounts**
- Proof: `carina.brinna` and `dolli.noell` hold GetChanges + GetChangesAll on the domain object (confirmed by BloodHound/adpath); `secretsdump -just-dc` dumps the whole NTDS.
- Risk: full domain compromise (krbtgt, all accounts) as soon as one of these accounts is compromised.
- Recommendation: remove replication rights from non-DC accounts; audit the domain ACLs.
- **Hardening note (2026-10-12):** during removal (`dsacls /R`), only `dolli.noell` had a direct ACE on the domain object; `carina.brinna` had none (confirmed by `Get-ADPrincipalGroupMembership`: only `Domain Users`, and absent from `dsacls $root` before any action). Its replication right announced at attack time (2026-10-03, via BloodHound/adpath) could not be found afterward; the finding remains documented as observed at attack time, with this attribution nuance.
- References: NIST PR.AA-05 · ANSSI vuln_dcsync · MITRE T1003.006.

**F-04 - Weak password policy**
- Proof: minimum length 4, Password Complexity disabled, passwords present in rockyou.
- Risk: trivial passwords, crackable offline and online.
- Recommendation: min length 14, complexity enabled, ban common passwords (Fine-Grained Password Policies).
- References: NIST PR.AA-01 · CIS 1.1 · ANSSI.

**F-05 - Default passwords**
- Proof: `lodovico.ronnie` and `brita.dawn` accept `Changeme123!` (must-change status), bypassable via an attacker-driven password change.
- Risk: predictable, reusable provisioned accounts.
- Recommendation: unique random passwords at creation, short expiry, track never-logged-on accounts.
- References: NIST PR.AA · MITRE T1078.

**F-06 - Service accounts (MSA) and Kerberoasting**
- Baseline finding: the 3 service accounts (`http_svc`, `exchange_svc`, `mssql_svc`) are Managed Service Accounts (`msDS-ManagedServiceAccount`), with an automatically-managed (non-crackable) password. DSInternals lists no kerberoastable account.
- **Concern cleared (2026-10-13):** a fresh `GetUserSPNs` (same `isadora.laurena` account) returns **"No entries found!"**. Explanation: `GetUserSPNs` only targets `objectClass=user` objects carrying an SPN; MSAs are not of that class and are therefore never returned by this tool. The crack logged in the attack journal (2026-10-03) could not have come from these accounts via this path — likely a logging confusion at the time, not a real MSA weakness. Consistent with DSInternals (0 kerberoastable account).
- Risk: residual, low — the MSAs are correctly managed, no confirmed compromise path.
- Recommendation: no corrective action needed on these 3 accounts; keep the habit of limiting SPNs to accounts that truly need them.
- References: NIST PR.AA · ANSSI vuln_kerberoast · MITRE T1558.003.

**F-07 - No account lockout**
- Proof: `--pass-pol` shows Account Lockout Threshold = None.
- Risk: unlimited brute-force and password spraying, with no detection or blocking.
- Recommendation: lockout threshold (e.g. 5 to 10 attempts), reset window, SIEM alerting on auth failures.
- References: NIST PR.AA / DE.CM · CIS · MITRE T1110.

**F-08 - Exploitable DnsAdmins membership**
- Proof: `rochette.biddy` and the `PROJECT MANAGEMENT` group are members of DnsAdmins; a member can load an arbitrary DLL into the DNS service (SYSTEM on the DC).
- Risk: SYSTEM code execution on the domain controller.
- Recommendation: empty DnsAdmins of unnecessary accounts, treat DnsAdmins as a privileged group (tiering, monitoring).
- References: NIST PR.AA · MITRE T1543 / T1574.

**F-09 - ADIDNS (CREATE_CHILD on DNS zones)**
- Proof: `bloodyAD get writable` shows CREATE_CHILD on DomainDnsZones / ForestDnsZones for any authenticated user (default behavior).
- Risk: DNS record injection, spoofing, NTLM relay.
- Recommendation: restrict record creation, monitor ADIDNS zones, disable legacy resolution (LLMNR/NBT-NS on clients).
- **Status (2026-10-13):** fix applied (`dsacls`: removal of the create right for `Authenticated Users` on the `DomainDnsZones` zone, reassigned read-only). However, the PingCastle re-scan still flags the `A-DnsZoneAUCreateChild` rule (0 pt, informational). Most likely hypothesis: PingCastle also/instead tests the `ForestDnsZones` partition (untouched by the fix) or a slightly different criterion. **To recheck** before the next iteration: apply the same removal on `ForestDnsZones` and compare.
- References: NIST PR.AA · MITRE T1557 / T1187.

**F-10 - Administrator delegable / password never expires**
- Proof: DSInternals (`Test-PasswordQuality`) lists `Administrator` under "accounts allowed to be delegated" and "passwords will never expire".
- Risk: an unconstrained-delegation service that captures Administrator's authentication can replay its TGT; a static secret indefinitely.
- Recommendation: enable "Account is sensitive and cannot be delegated" on privileged accounts, place them in `Protected Users`, apply a password expiry.
- References: NIST PR.AA · ANSSI vuln_delegation · MITRE T1558 / T1550.

**F-11 - Print Spooler remotely accessible on DC01**
- Proof: critical Purple Knight indicator "Domain controller with Print Spooler service remotely accessible".
- Risk: the Spooler service on a DC exposes PrintNightmare (CVE-2021-1675/34527) and enables coercion attacks (PrinterBug) forcing an NTLM authentication from the DC to an attacker, exploitable via relay (e.g. to ADCS or LDAP) for a domain takeover.
- Recommendation: disable the Print Spooler service on all domain controllers (`Stop-Service Spooler ; Set-Service Spooler -StartupType Disabled`), or at least via the GPO "Allow Print Spooler to accept client connections" = Disabled on the Domain Controllers OU.
- References: NIST PR.PS · MITRE T1187 (coercion) / CVE-2021-34527.

**F-12 - LDAP signing / channel binding not required on DC01**
- Proof: Purple Knight indicator "LDAP signing not required on DCs" (fail). The "LDAP channel binding not required on DCs" indicator failed to run (Community edition) — to reconfirm manually (`ntdsutil` / `LDAPServerIntegrity` registry key).
- Risk: without mandatory LDAP signing, cleartext LDAP requests are vulnerable to NTLM relay (ntlmrelayx to LDAP/LDAPS); without channel binding, relaying to LDAPS remains possible despite TLS.
- Recommendation: enable `LDAPServerIntegrity = 2` (required) on the DCs and `LdapEnforceChannelBinding = 2`, then validate no application breakage before generalizing.
- References: NIST PR.AA / PR.DS · ANSSI vuln_ldap_signing · MITRE T1557.001.

**F-13 - NTLMv1/LM allowed**
- Proof: PingCastle rule `S-OldNtlm` (15 pts) — the domain's LAN Manager Authentication Level allows NTLMv1 and/or LM.
- Risk: NTLMv1 is crackable offline in seconds (56-bit DES per half); LM is trivially crackable. An attacker in a relay position (e.g. via coercion, F-11) can capture and crack these authentications far more easily than NTLMv2.
- Recommendation: set `LmCompatibilityLevel = 5` (NTLMv2 only, refuse LM/NTLMv1) via the GPO "Network security: LAN Manager authentication level", after checking no legacy client depends on it.
- References: NIST PR.DS · ANSSI vuln_ntlm · MITRE T1557 / T1212.

**F-14 - LAPS not installed**
- Proof: PingCastle rule `A-LAPS-Not-Installed` (15 pts) — no local admin password management solution is deployed.
- Risk: without LAPS, the local admin account password is often identical across all machines/servers (common deployment image); compromising a single machine enables generalized pass-the-hash lateral movement.
- Recommendation: deploy LAPS (Legacy or native Windows LAPS on Server 2023+/recent updates), with automatic rotation and read delegation restricted to the appropriate admin groups.
- **Observed lab limitation:** this domain has only one DC and no member machine / "Servers" OU (`Get-ADOrganizationalUnit -Filter *` confirms). LAPS protects the local admin account of *non-DC* machines; there is therefore no representative target to demonstrate in this topology. Remediation documented but **not deployed on a real machine**.
- **Correction (2026-10-13):** contrary to expectations, the PingCastle rule `A-LAPS-Not-Installed` **disappeared** in the AFTER re-scan. Explanation: `Update-LapsADSchema` (first step of Wave 3ter) ran successfully before the following commands failed (targeting a non-existent OU). PingCastle likely detects the **presence of the extended LAPS schema**, not a real deployment on machines. Finding F-14 therefore remains valid in substance (no machine in this domain actually uses LAPS) despite the automated indicator disappearing — a nuance to keep in mind when reading the AFTER score.
- References: NIST PR.AA · ANSSI vuln_laps · MITRE T1078 / T1550.002.

**Accepted residual risk — SPN/UPN settable by non-privileged principals**
- Proof: Purple Knight BEFORE and AFTER (persistent finding) — "Non-privileged principal able to set a service principal name" and "...a user principal name" (High).
- Risk: an attacker with a basic user account can potentially self-assign an SPN (opening a targeted Kerberoasting path) or modify its own UPN (naming spoofing, relevant especially in ADCS ESC9/ESC10 — not applicable here, no ADCS in this lab).
- Decision: **not fixed, risk accepted**. This is the default AD schema behavior since Windows Server 2003 ("Self-Write" right on `servicePrincipalName`/`userPrincipalName`), needed for many services to work normally. Removing it requires modifying the schema `defaultSecurityDescriptor` (forest-wide scope, application-breakage risk) — disproportionate for this lab. To be monitored rather than fixed: alert on SPN/UPN modification by a non-admin account (SOC project link).
- References: NIST DE.CM · MITRE T1098.

## 6. Remediation roadmap (prioritized)

| Wave | Actions | Effort | NIST function |
|------|---------|--------|---------------|
| Wave 1 (quick wins) | Purge descriptions (F-02), reset weak and default accounts (F-05, F-06), enable pre-auth (F-01) | Low | Protect |
| Wave 2 (policy) | Harden the password policy + complexity (F-04), enable account lockout (F-07) | Medium | Protect / Detect |
| Wave 3 (rights) | Remove non-DC DCSync rights (F-03), clean up DnsAdmins (F-08), restrict ADIDNS (F-09) | Medium | Protect / Govern |
| Wave 3bis (service/transport hardening) | Disable Print Spooler on DCs (F-11), require LDAP signing + channel binding (F-12), disable NTLMv1/LM (F-13) | Low | Protect |
| Wave 3ter (local secrets management) | Deploy LAPS (F-14) | Medium | Protect |
| Wave 4 (detection) | SIEM/SOC rules on AS-REP, Kerberoast, DCSync, auth failures | Medium | Detect / Respond |

Command detail: see [hardening-plan.md](hardening-plan.md).

## 7. NIST CSF 2.0 alignment

| Function | What the lab revealed | Actions taken |
|----------|------------------------|---------------|
| Govern | No governance of privileged accounts (DnsAdmins, broad replication) | Privilege management policy, tiering |
| Identify | Attack paths and sensitive accounts mapped (BloodHound/adpath) | Rights inventory, periodic ACL review |
| Protect | Weak/exposed passwords, no lockout, overly broad rights | Hardening (waves 1 to 3) |
| Detect | No detection of the attacks performed (AS-REP, Kerberoast, DCSync, brute) | SOC detection rules |
| Respond | No revocation / krbtgt reset procedure | Response runbook, double krbtgt reset |
| Recover | AD backup/restore not evaluated | System state backup, restore test |

## 8. Conclusion

The domain went from "trivial full compromise" to a **hardened and verified state**. The full chain
(AS-REP, Kerberoast, DCSync, Pass-the-Hash) demonstrated that basic password and rights-management
weaknesses are enough to take full control of an AD. The findings were corroborated by two independent
scanners (PingCastle, Purple Knight), which also revealed 4 weaknesses not detected by the attack alone
(F-11 to F-14).

After applying the hardening plan (waves 1 to 3ter), re-scanning with all 4 tools confirms a measurable,
significant improvement: **native baseline and DSInternals 100% clean**, **PingCastle 70→35/100 (-50%)**,
**Purple Knight 79%→97% (B+), 0 critical IOE** (vs 3 before). 11 of the 14 initial findings are fixed and
verified, 1 was already healthy (F-06), 1 is partially handled and documented for a future iteration (F-09,
ADIDNS on `ForestDnsZones`), 1 is not applicable to the lab topology (F-14, LAPS without a member machine).
One residual risk (SPN/UPN self-write) is knowingly accepted rather than fixed, the security/stability
trade-off being unfavorable at scale.

A notable methodological lesson: this lab seeds some insecure values **via GPO**, not only in local
configuration — a registry-key-only fix may appear to work locally while being invisible to a scanner that
evaluates the effective policy at the GPO level. Residual debt and detection are handled in a follow-up SOC
project.

---

*Frameworks: NIST CSF 2.0 / CIS / ANSSI / MITRE ATT&CK.*
