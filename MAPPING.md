# Attack ↔ defense cross-reference

The heart of the purple approach: each **offensive** technique in the kill chain is tied to its
**detection**, its **remediation**, and the **reference control** that covers it. This is the
bridge between the red side ([`report/`](report/)) and the blue side ([`audit/`](audit/)).

| # | Technique (MITRE ATT&CK) | Attack — what is abused | Detection (Event ID) | Remediation | Framework |
|---|--------------------------|--------------------------|----------------------|-------------|-----------|
| 1 | **T1087** Account Discovery | **Anonymous** LDAP enumeration → domain map | 1644 (expensive LDAP queries) | `RestrictAnonymous`, remove `ANONYMOUS LOGON` | ANSSI anonymous · NIST **PR.AC** |
| 2 | **T1558.004** AS-REP Roasting | `DONT_REQ_PREAUTH` accounts → hash without auth | 4768 without pre-auth, RC4 | Remove the flag, force AES | ANSSI · NIST **PR.AC / PR.DS** |
| 3 | **T1110** Password spraying | Weak policy (min 4, no lockout) | 4625 in bursts | Length ≥ 14, lockout, complexity | CIS PwPolicy · NIST **PR.AC** |
| 4 | **T1069.002** Permission Groups Disc. | Graph mapping (ACLs, nesting) | 4661 / directory access | ACL review, tiered model | ANSSI · NIST **ID.AM / PR.AC** |
| 5 | **T1222** ACL abuse (`GenericAll`) | Password reset + add to a privileged group | 4728 / 4732 / 5136 | Remove excessive ACEs, audit groups | ANSSI priv control · NIST **PR.AC** |
| 6 | **T1484 / DnsAdmins** | DLL loaded by the DNS service (SYSTEM) | 7040/7036 + registry key | Empty `DnsAdmins`, watch `ServerLevelPluginDll` | ANSSI · NIST **PR.AC / DE.CM** |
| 7 | **T1558.003** Kerberoasting | Service account (SPN) + weak pw → RC4 TGS | 4769 RC4 (etype 0x17) | **gMSA**, pw ≥ 25 chars, AES only | ANSSI svc accounts · NIST **PR.AC / PR.DS** |
| 8 | **T1003.006** DCSync | `GetChanges`/`GetChangesAll` rights → NTDS dump | 4662 (non-DC account) | Audit replication rights | ANSSI · NIST **PR.AC / DE.CM** |
| 9 | **T1550.002** Pass-the-Hash | NTLM hash → auth without the password | 4624 LogonType=3 NTLM | Protected Users, disable NTLM, LAPS | CIS · NIST **PR.AC / PR.DS** |
| 10 | **T1071 / C2** Beaconing (Caldera) | Agent calling back to the server over HTTP | 4698 (scheduled task), outbound flow | EDR, outbound filtering/proxy, schtasks monitoring | NIST **DE.CM / PR.PT** |

## How to read it

- **Red columns (Attack / MITRE)** → detailed in the report [`report/kill-chain-report.pdf`](report/).
- **Blue columns (Detection / Remediation / Framework)** → measured and quantified in [`audit/`](audit/) (PingCastle 70→35, Purple Knight 79%→97%).

## The key point

None of these weaknesses is exotic — it's their **chaining** that leads to Domain Admin. Closing a
single strong link (the kerberoastable + DCSync service account, or the ACL path) **breaks the
chain**. That is the whole point of reasoning in terms of a graph rather than a checklist.
