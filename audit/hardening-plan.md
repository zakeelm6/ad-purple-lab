# Hardening plan - sevenkingdoms.local (DC01)

> Remediation of findings F-01 to F-14 from the [audit report](audit-report.md).
> PowerShell commands to run on the DC (Administrator session). Training lab.
> Method: 1) BEFORE baseline scan, 2) apply the waves, 3) AFTER re-scan, 4) report the delta in §4 of the report.

---

## 0. Baseline (BEFORE hardening)

Do this once, for the reference point:

- **PingCastle**: `PingCastle.exe --healthcheck --server sevenkingdoms.local` -> save the HTML report.
- **Purple Knight**: run `PurpleKnight.exe` (Active Directory Security Indicators) -> save the report.
- **DSInternals** (weak-password accounts):
  ```powershell
  Install-Module DSInternals -Scope CurrentUser -Force ; Import-Module DSInternals
  Get-ADReplAccount -All -Server DC01 | Test-PasswordQuality -WeakPasswordsFile C:\rockyou.txt
  ```
  Note the number of accounts in `WeakPassword` and `DuplicatePasswordGroups`.

---

## Wave 1 - Quick wins

### F-01 - Re-enable Kerberos pre-auth (AS-REP)
```powershell
# list accounts without pre-auth
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Select SamAccountName
# fix (all)
Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | ForEach-Object {
  Set-ADAccountControl $_ -DoesNotRequirePreAuth $false
}
```

### F-02 - Purge cleartext passwords from descriptions
```powershell
# spot them
Get-ADUser -Filter * -Properties Description |
  Where-Object { $_.Description -match 'pass|pwd|password' } |
  Select SamAccountName, Description
# clear (after noting/rotating the affected passwords)
Get-ADUser -Filter * -Properties Description |
  Where-Object { $_.Description -match 'pass|pwd|password' } |
  ForEach-Object { Set-ADUser $_ -Description '' }
```

### F-05 / F-06 - Reset default-password / weak service accounts
```powershell
# function: strong random password
function New-StrongPass { -join ((33..126) | Get-Random -Count 24 | ForEach-Object {[char]$_}) }

# affected accounts (adapt the list)
'lodovico.ronnie','brita.dawn','http_svc','exchange_svc','mssql_svc' | ForEach-Object {
  $p = New-StrongPass
  Set-ADAccountPassword -Identity $_ -Reset -NewPassword (ConvertTo-SecureString $p -AsPlainText -Force)
  "$_ : $p"   # record offline, securely
}
# ideal for service accounts: move to gMSA (see Wave 3)
```

---

## Wave 2 - Password policy and lockout

### F-04 - Length and complexity (domain policy)
```powershell
# via the Default Domain Policy GPO, or on the command line (target values)
Set-ADDefaultDomainPasswordPolicy -Identity sevenkingdoms.local `
  -MinPasswordLength 14 -ComplexityEnabled $true -PasswordHistoryCount 24 `
  -MinPasswordAge (New-TimeSpan -Days 1) -MaxPasswordAge (New-TimeSpan -Days 90)
```

### F-07 - Account lockout
```powershell
Set-ADDefaultDomainPasswordPolicy -Identity sevenkingdoms.local `
  -LockoutThreshold 10 `
  -LockoutObservationWindow (New-TimeSpan -Minutes 15) `
  -LockoutDuration (New-TimeSpan -Minutes 15)
```
> Detection: forward Event IDs 4625 (logon failure) and 4740 (lockout) to the SIEM / SOC.

---

## Wave 3 - Rights and privileged groups

### F-03 - Remove DCSync rights from non-DC accounts
```powershell
# find who holds replication rights (besides DCs / legitimate Domain Admins)
# GUIDs: DS-Replication-Get-Changes = 1131f6aa-... ; Get-Changes-All = 1131f6ad-...
$root = (Get-ADDomain).DistinguishedName
(Get-Acl "AD:$root").Access |
  Where-Object { $_.ObjectType -in '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' } |
  Select IdentityReference, ActiveDirectoryRights, ObjectType
# remove the ACE for carina.brinna / dolli.noell (via dsacls or Set-Acl)
dsacls $root /R "sevenkingdoms\carina.brinna"
dsacls $root /R "sevenkingdoms\dolli.noell"
```

### F-08 - Clean up DnsAdmins
```powershell
Get-ADGroupMember DnsAdmins
Remove-ADGroupMember DnsAdmins -Members rochette.biddy,'PROJECT MANAGEMENT' -Confirm:$false
# treat DnsAdmins as a privileged group (tiering, change monitoring)
```

### F-09 - Restrict ADIDNS (CREATE_CHILD on DNS zones)
```powershell
# audit the "Create all child objects" ACE on AD-integrated DNS zones
# remove the create right from "Authenticated Users" if unneeded (via ADSI Edit / dsacls)
# on clients: disable LLMNR and NBT-NS via GPO to cut relay paths
```

### F-10 - Protect privileged accounts against delegation
```powershell
# mark Administrator (and privileged accounts) non-delegable
Set-ADAccountControl -Identity Administrator -AccountNotDelegated $true
# place them in Protected Users (disables NTLM/RC4 for these accounts: test in prod)
Add-ADGroupMember -Identity 'Protected Users' -Members Administrator
# remove "password never expires"
Set-ADUser -Identity Administrator -PasswordNeverExpires $false
```

### Service accounts -> gMSA (structural hardening)
```powershell
# KDS prerequisite (once)
Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10))
New-ADServiceAccount -Name svc_http_gmsa -DNSHostName dc01.sevenkingdoms.local `
  -PrincipalsAllowedToRetrieveManagedPassword DC01$
```

---

## Wave 3bis - Service / transport hardening (found by Purple Knight)

### F-11 - Disable Print Spooler on the DC
```powershell
Stop-Service Spooler -Force
Set-Service Spooler -StartupType Disabled
# verify
Get-Service Spooler | Select Status, StartType
```
> If Spooler is required by another role (print server), isolate it instead via the GPO
> "Allow Print Spooler to accept client connections" = Disabled on the Domain Controllers OU,
> and let the service run locally only (no remote RPC).

### F-12 - Require LDAP signing and channel binding
```powershell
# LDAP signing (LDAPServerIntegrity = 2 -> required)
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LDAPServerIntegrity" -Value 2 -PropertyType DWord -Force

# LDAP channel binding (LdapEnforceChannelBinding = 2 -> always)
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LdapEnforceChannelBinding" -Value 2 -PropertyType DWord -Force

Restart-Service NTDS -Force
```
> Test in the lab before generalizing to prod: can break non-TLS or misconfigured LDAP clients
> (check the NTDS/Directory Service event log before moving from 1 to 2).

### F-13 - Disable NTLMv1 / LM
```powershell
# LmCompatibilityLevel = 5 -> send NTLMv2 only, refuse LM & NTLM
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
  -Name "LmCompatibilityLevel" -Value 5 -PropertyType DWord -Force
```
> Ideally via the GPO "Network security: LAN Manager authentication level" = "Send NTLMv2 response only.
> Refuse LM & NTLM", pushed across the whole domain (not just the DC). First check that no legacy
> equipment (printers, old NAS) depends on LM/NTLMv1.

---

## Wave 3ter - LAPS (local admin password management)

> **Not demonstrated in this lab (observed 2026-10-13).** This domain has only one DC and no
> "Servers" OU / member machine (`Get-ADOrganizationalUnit -Filter *` only returns `Domain Controllers`).
> LAPS protects the local admin account of **non-DC** machines: there is no relevant target here for a
> representative demonstration. `Update-LapsADSchema` extends the AD schema globally and can be run
> safely, but `Set-LapsADComputerSelfPermission` / `Set-LapsADReadPasswordPermission` require a real
> target OU/object and fail otherwise (`The object does not exist`). **F-14 therefore remains
> "recommended, not applicable to this topology"** in the report — the PingCastle finding
> `A-LAPS-Not-Installed` will remain present in the AFTER re-scan for this documented reason, not by oversight.

### F-14 - Deploy LAPS (reference commands for an environment with member machines)
```powershell
# Native Windows LAPS (Server 2023+/recent updates): enable the AD schema
Update-LapsADSchema

# Delegate LAPS password reads to a restricted admin group
Set-LapsADComputerSelfPermission -Identity "OU=Servers,DC=sevenkingdoms,DC=local"
Set-LapsADReadPasswordPermission -Identity "OU=Servers,DC=sevenkingdoms,DC=local" -AllowedPrincipals "Domain Admins"

# Enable LAPS via GPO (or directly in the registry for a quick test) on target machines
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS" `
  -Name "BackupDirectory" -Value 1 -PropertyType DWord -Force   # 1 = AD, 2 = Entra ID
```
> If the Windows Server version does not support native LAPS, use the Legacy version (Microsoft LAPS,
> `AdmPwd.PS` + the client-side GPO extension). Verify the result with `Get-LapsADPassword` after rotation.

---

## Wave 4 - Detection (SOC project link)

Rules to put in place (Sigma / ELK) on the techniques used:
- AS-REP roasting: Event 4768 with RC4 encryption type / missing pre-auth.
- Kerberoasting: Event 4769 in bulk, RC4/AES encryption on service accounts.
- DCSync: Event 4662 with the replication GUIDs, from a non-DC source.
- Brute-force / spraying: volume of Event 4625, Event 4740 (lockout).

---

## Re-scan (AFTER hardening)

Re-run the 3 tools from section 0 and report in §4 of the report:

| Tool | BEFORE | AFTER | Expected delta |
|------|--------|-------|----------------|
| PingCastle (overall score, 0=better) | 70/100 | | drop toward ≤30 |
| Purple Knight (overall score) | 79% (C-), 18 IOEs incl. 3 critical | | rise toward ≥90% |
| DSInternals (weak-password accounts) | 1 | | toward 0 |

Number detail: [scan-baseline.md](scan-baseline.md) §5.

---

*Paired with the [audit report](audit-report.md). Frameworks: NIST CSF 2.0 / CIS / ANSSI.*
