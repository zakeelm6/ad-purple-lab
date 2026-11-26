# AD Purple Lab — learning Active Directory attack **and** defense

<p align="center">
  <a href="https://github.com/zakeelm6/ad-purple-lab/actions/workflows/build-report.yml"><img src="https://github.com/zakeelm6/ad-purple-lab/actions/workflows/build-report.yml/badge.svg" alt="build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="license"></a>
  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome">
  <img src="https://img.shields.io/badge/status-active-success.svg" alt="status">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Purple%20Team-6e40c9?style=for-the-badge" alt="purple team">
  <img src="https://img.shields.io/badge/Active%20Directory-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="active directory">
  <img src="https://img.shields.io/badge/MITRE%20ATT%26CK-C8102E?style=for-the-badge" alt="mitre att&ck">
  <img src="https://img.shields.io/badge/NIST%20CSF%202.0-005288?style=for-the-badge" alt="nist csf">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/MITRE%20Caldera-FF2D2D?style=flat-square" alt="caldera">
  <img src="https://img.shields.io/badge/BloodHound-1A1A1A?style=flat-square" alt="bloodhound">
  <img src="https://img.shields.io/badge/PingCastle-2C3E50?style=flat-square" alt="pingcastle">
  <img src="https://img.shields.io/badge/Purple%20Knight-6e40c9?style=flat-square" alt="purple knight">
  <img src="https://img.shields.io/badge/Impacket-2b6cb0?style=flat-square" alt="impacket">
  <img src="https://img.shields.io/badge/NetExec-111?style=flat-square" alt="netexec">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3670A0?style=flat-square&logo=python&logoColor=white" alt="python">
  <img src="https://img.shields.io/badge/PowerShell-5391FE?style=flat-square&logo=powershell&logoColor=white" alt="powershell">
  <img src="https://img.shields.io/badge/Kali%20Linux-557C94?style=flat-square&logo=kalilinux&logoColor=white" alt="kali">
  <img src="https://img.shields.io/badge/KVM-libvirt-E95420?style=flat-square" alt="kvm">
  <img src="https://img.shields.io/badge/LaTeX-008080?style=flat-square&logo=latex&logoColor=white" alt="latex">
  <img src="https://img.shields.io/badge/ANSSI%20%2F%20CIS-hardening-1f6feb?style=flat-square" alt="anssi cis">
</p>

<p align="center"><b>PingCastle 70 → 35/100 · Purple Knight 79% → 97% · 3 → 0 critical IOEs</b></p>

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

<table>
  <tr>
    <th>Purple Knight — BEFORE hardening</th>
    <th>Purple Knight — AFTER hardening</th>
  </tr>
  <tr>
    <td><img src="audit/img/purpleknight-before-79.png" alt="Purple Knight 79% before" width="420"></td>
    <td><img src="audit/img/purpleknight-after-97.png" alt="Purple Knight 97% after" width="420"></td>
  </tr>
</table>

<p>
  <img src="audit/img/pingcastle-before-gauge.png" alt="PingCastle risk gauge before" width="420"><br>
  <sub>PingCastle risk gauge before hardening (lower is better) — full before/after detail in <a href="audit/">audit/</a>.</sub>
</p>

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
