# Lab setup

Building a reproducible, deliberately vulnerable Active Directory lab.

## Contents

- **[`SETUP-KVM.md`](SETUP-KVM.md)** — step-by-step guide: install a Windows Server on KVM, promote
  it to a domain controller for `sevenkingdoms.local`, then make it "attackable". KVM-native path
  (GOAD has no official KVM provider).
- **[`vulnad.ps1`](vulnad.ps1)** — *wazehell*'s arming script
  ([vulnerable-AD](https://github.com/WazeHell/vulnerable-ad)): creates users, groups, abusable ACLs,
  kerberoastable SPNs, AS-REP accounts and weak passwords. Run it **on the DC** (dot-source:
  `. .\vulnad.ps1` then `Invoke-VulnAD`).

## Express summary

1. Windows Server 2022 VM on the libvirt `default` network (`192.168.122.0/24`).
2. Static IP, rename to `DC01`, promote to DC (`Install-ADDSForest`).
3. Make the lab "attackable": disable Defender + firewall **on this lab DC only**.
4. Run `vulnad.ps1` to seed the vulnerabilities.
5. Attack from Kali (host) → see [`../report/`](../report/) and [`../adkill/`](../adkill/).

> ⚠️ Disabling Defender/firewall is done **only** on an isolated lab DC, never on a real machine.
> The whole lab is strictly personal.

## Credit

Lab based on *wazehell*'s [`vulnerable-AD`](https://github.com/WazeHell/vulnerable-ad).
