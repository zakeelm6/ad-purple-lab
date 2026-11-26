# AD Purple Lab — learning Active Directory attack **and** defense

<!-- Build badge: after creating the repo, replace <OWNER> and uncomment the line below.
[![build-report](https://github.com/<OWNER>/vulnerable-adg/actions/workflows/build-report.yml/badge.svg)](https://github.com/<OWNER>/vulnerable-adg/actions/workflows/build-report.yml)
-->

![Lab topology](docs/topology.svg)

An end-to-end **purple team** academic project on a deliberately vulnerable Active Directory
lab: **attack → harden → audit**. We compromise the domain, then close the gaps and **measure**
the result with PingCastle and Purple Knight. The goal is to **learn**, not to ship a turnkey
attack tool.

### Measured result (before → after hardening)

| Auditor | Before | After |
|---------|--------|-------|
| **PingCastle** (lower = better) | 70 / 100 | **35 / 100** |
| **Purple Knight** (higher = better) | 79 % (C-), 3 critical IOEs | **97 % (B+), 0 critical IOE** |

The full loop: prove the attack, *then* prove the defense works.

> ⚠️ **Legal notice.** This repository targets a **strictly personal, isolated** lab, built from
> *wazehell*'s [`vulnerable-AD`](https://github.com/WazeHell/vulnerable-ad) project. The techniques
> described must only be used on a system you own or are explicitly authorized to test. All
> credentials, hashes and passwords have been **replaced with placeholders** (`<REDACTED-...>`):
> nothing here is directly replayable elsewhere.

## What the project contains

| Folder | Content | Purpose |
|--------|---------|---------|
| [`setup/`](setup/) | Lab build guide (KVM) + `vulnad.ps1` arming script | Build a reproducible vulnerable DC |
| [`report/`](report/) | Full LaTeX kill-chain report (sanitized, professional deliverable) | Understand each phase: objective, tools, decision, detection, remediation |
| [`adkill/`](adkill/) | Small Python AD *playbook* CLI (technique catalog + decision engine) | Orient yourself during an AD pentest / CTF: "I found X → I try Y" |
| [`caldera/`](caldera/) | MITRE Caldera C2 emulation guide + custom abilities | Replay the kill chain as C2 and observe it from the defensive side |
| [`audit/`](audit/) | **Defensive side (GRC)**: ANSSI/CIS hardening + PingCastle & Purple Knight audit, quantified before/after, NIST CSF 2.0 mapping | Prove the remediation works — the audit deliverable |
| [`MAPPING.md`](MAPPING.md) | **Attack ↔ defense cross-reference**: each MITRE technique → detection → remediation → framework | The red/blue bridge in one table |

## Suggested learning path

1. **Build the lab** → [`setup/SETUP-KVM.md`](setup/SETUP-KVM.md)
2. **Read the kill chain** → [`report/kill-chain-report.pdf`](report/) (the offensive core)
3. **Orient with ADKill** → [`adkill/README.md`](adkill/README.md)
4. **Emulate with C2** → [`caldera/README.md`](caldera/README.md)
5. **Harden & audit** → [`audit/README.md`](audit/README.md) (the defensive side, PingCastle + Purple Knight)

## Purple team approach

Every technique is presented in three parts:

- **What it's for** (the offensive mechanism)
- **Decision schema** (when to use it, the alternatives)
- **Detection & remediation** (the Windows Event ID, the defensive fix)

It's this *attack **and** defense* story, measured, that makes the exercise valuable — not the
compromise itself.

## The test domain (example)

The reference lab is a single-DC domain `sevenkingdoms.local` (Game of Thrones names generated
by `vulnad.ps1`). The IP addresses (`192.168.122.0/24`) are those of the default libvirt network —
adapt them to your environment.

## License

Educational content — see [`LICENSE`](LICENSE). Reuse freely to learn and teach defensive
security. No warranty; authorized lab use only.
