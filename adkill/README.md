# ADKill — CTF/Pentest AD Playbook Engine

A small Python CLI that acts as an Active Directory **attack playbook**, inspired by the logic of
MITRE Caldera but with **no automatic execution**: ADKill never launches anything against a target.
It **orients you** — based on what you have already found, it tells you which technique to try next
and with which command.

It is a **learning** tool: it helps you reason "I found X → I try Y" instead of memorizing
commands by heart.

## What it contains

- **7 phases**: Reconnaissance → Initial Access → Enumeration → Privilege Escalation → Pivoting → Domain Dominance → Persistence
- **31 cataloged techniques**, each with: MITRE ATT&CK ID, the list of possible tools (and the recommended one), the template command, the detection hint
- **24 findings** (observations) and **34 decision rules** linking a finding to the technique to try
- A persistent **session** (`~/.adkill/session.json`): your creds, hashes, findings, completed techniques

## Install

```bash
pip install rich          # only dependency
python3 adkill.py
```

## Usage

On launch, ADKill asks for the target info (DC IP, domain) and opens an interactive menu:

| Option | Role |
|--------|------|
| **Phases** | Browse techniques by phase |
| **Suggest next** | Based on your findings, what to try next (the decision engine) |
| **Generate command** | Generate a technique's command, pre-filled with your session variables |
| **Add finding / cred / hash** | Record what you discover (feeds the suggestions) |
| **Progress** | Progress by phase |
| **Cheatsheet / Creds** | Quick view |

### The typical loop

1. You run a scan → you add the finding `ports-open`
2. `Suggest next` proposes *LDAP anon*, *SMB null*, *DNS enum*
3. You obtain a first account → `add cred` + finding `cred-found`
4. `Suggest next` proposes *BloodHound*, *Kerberoasting*, *shares*, *ADCS*…
5. You progress through the graph until `domain-admin`

### Example decision logic

```
finding "dcsync-rights"   → technique "dcsync"    (GetChanges* rights → DCSync)
finding "admin-hash"      → technique "pth"        (admin hash → Pass-the-Hash)
finding "spn-users"       → technique "kerberoast" (SPN accounts → Kerberoasting)
```

## Architecture

| File | Role |
|------|------|
| `adkill.py` | CLI + TUI (rich) |
| `techniques.py` | Catalog of the 31 techniques (data) |
| `engine.py` | Decision engine (findings → techniques) |
| `session.py` | Session persistence (creds, hashes, findings) |

> ADKill **launches no attack**: it generates copy-paste commands and orients you. Execution stays
> 100% manual and under your control, in an authorized lab.
