# C2 emulation with MITRE Caldera — lab guide

This folder documents how to **replay the AD kill chain through a C2 framework** (MITRE Caldera)
in the lab, and how to **observe it from the defensive side**. It is a teaching aid: understand
how a C2 works — from the attacker side (automate) *and* the defender side (detect).

> ⚠️ Isolated personal lab only. Caldera is a legitimate adversary-emulation framework (published
> by MITRE for purple teams). Use it only on machines you own.

## Why a C2, and why low-priv

The manual kill chain (see [`../report/`](../report/)) runs from Kali with impacket. A **C2**
inverts the logic: an *agent* is dropped on the target and **calls back** to the server at regular
intervals to receive orders (beaconing). This is the real modus operandi of Cobalt Strike, Sliver,
Havoc…

Key lab point: the agent is **not** dropped as an administrator, but with the first **low-privilege**
account of the chain, on a **domain-joined workstation**. This simulates a real compromised employee
machine — and we must **escalate**.

## The 4 Caldera objects

```
AGENT  →  ABILITY  →  ADVERSARY  →  OPERATION
(target)  (1 ATT&CK   (plan =        (run the plan
          action)     ordered list)   on an agent group)
```

## Walkthrough (high level)

1. **Server**: run Caldera on the attacker host (`python3 server.py --insecure`), UI at `http://localhost:8888`.
2. **Agent**: via the *Agents → Deploy* tab, Caldera provides the Sandcat agent deployment command. Run it on the target with the low-priv account (a scheduled task running under that account yields a `Priv: User` agent).
3. **Adversary**: *Adversaries* tab → create a profile = an ordered list of abilities (recon → kerberoast…). The custom abilities in this folder (`abilities/`) import into the *stockpile*.
4. **Operation**: *Operations* tab → run the profile against the agent group. Commands are sent each beacon; each result (stdout) is collected and visible in the UI.

Everything can also be driven through the **REST API** (`/api/v2/...`) — handy for scripting.

## The custom abilities ([`abilities/`](abilities/))

Caldera ships 2164 abilities (stockpile + atomic), but many depend on external payloads (PowerView,
Rubeus) or only run on a DC. These 5 custom abilities use **only native Windows tools**, so they
work even from a workstation without the RSAT module:

| File | MITRE technique | What it does |
|------|-----------------|--------------|
| `enum_acl.yml` | T1069.002 | Current user's rights/groups (`whoami /groups`) |
| `enum_admins.yml` | T1069.002 | Domain/Enterprise Admins members (`net group`) |
| `enum_computers.yml` | T1018 | Domain computers |
| `enum_spn_users.yml` | T1558.003 | Accounts with SPN (Kerberoasting targets) |
| `request_tgs.yml` | T1558.003 | Request TGS tickets (`setspn`) |

Import: copy the `.yml` files into `plugins/stockpile/data/abilities/<tactic>/` of your Caldera
install, or register them via the API `POST /api/v2/abilities`.

## Key lesson: workstation ≠ DC

Abilities relying on the **RSAT AD** module (`Get-ADUser`, `Get-ADComputer`) **fail on a workstation**
(that module isn't installed there) but succeed on a DC. The **native** tools (`net`, `nltest`,
`setspn`) work everywhere. This is exactly how a real employee machine behaves — an important lesson
about the difference between an "everything-on-the-DC" lab and a realistic target.

## Defensive side (the purple essence)

A C2 agent leaves exploitable traces:

- **Beaconing**: regular HTTP callbacks to the same IP (detectable via *jitter*).
- **Binary on disk** + a suspicious **scheduled task** (Event **4698**).
- Abnormal **child process**.

**Remediation:** an active EDR (in the lab, Windows Defender did block the agent — proof it works),
outbound filtering/proxy, scheduled-task creation monitoring. Principle to remember: *if Defender
blocked me in the lab, it blocks the attacker in prod*.

## Prerequisites encountered (the instructive part)

Standing up this scenario requires configuring the environment — documented in detail in
[`../report/`](../report/), §Phase 6:

- **DC DNS** to repair if the DnsAdmins exploit broke it (`ServerLevelPluginDll` key under
  `...\DNS\InternalParameters`, not `...\Parameters`).
- **Joining a workstation** is possible with a plain domain account (`ms-DS-MachineAccountQuota`
  = 10 by default).
- **Defender** active on a real workstation: must be handled (that's the defensive point).
