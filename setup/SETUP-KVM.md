# Setup — vulnerable-AD on KVM (1 DC)

> **KVM-native path** to build the lab (GOAD has no official KVM provider).
> One Windows Server VM promoted to a DC + the `vulnad.ps1` script. Attacker = your **Kali host**
> (tools already installed).
> ⚠️ Local lab only. We disable Defender/firewall **on the lab DC** so the attacks work — never on
> a real machine.

Script used: [`vulnad.ps1`](vulnad.ps1) (wazehell, `Invoke-VulnAD`).

---

## 0. Prerequisites

- **Windows Server 2022 ISO** (Microsoft Evaluation Center, 64-bit, EN; 180-day eval, no license).
- **VirtIO drivers** for KVM: `virtio-win.iso`.
- A host with virtualization enabled (VT-x/AMD-V) and `libvirt`/`virt-manager` installed.
- DC sizing: **4–6 GB RAM, 2 vCPU, 60 GB disk**.

## 1. Get the Windows Server ISO

- Microsoft Evaluation Center → **Windows Server 2022** (or 2019/2025), 64-bit ISO, EN.
- **Direct link (2022, 64-bit EN)** — bypasses the form:
  ```bash
  cd ~/isos
  wget --content-disposition -c "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US" -O WS2022.iso
  ls -lh WS2022.iso   # should be ~4.7-5.2 GB; if 252 MB => truncated download, re-run with -c
  ```
- ⚠️ Activate the VM online within the **first 10 days** or it auto-shuts-down (the `default` NAT is enough).

## 2. Create the VM in virt-manager (KVM)

```bash
sudo systemctl enable --now libvirtd
virt-manager &
```
- **New VM → Local install media** → select the ISO.
- OS type: *Microsoft Windows Server 2022*.
- RAM: `5120` (5 GB), CPU: `2`.
- Disk: `60 GB` (qcow2, thin-provisioned).
- **Network: keep the default libvirt network** (`default`, NAT, `192.168.122.0/24`). Your Kali host
  reaches the VM directly through `virbr0` — no extra network config.
- Finish → the VM boots into the Windows installer.

## 3. Install Windows Server — screen by screen

At boot, if asked *Press any key to boot from CD* → press a key.

1. **Language / keyboard**: leave EN → *Next* → *Install now*.
2. **Edition**: choose **"Standard (Desktop Experience)"**.
   > *Desktop Experience* = with a GUI. **Required** here (without it you get command-line only). Avoid *Server Core*.
3. **License**: tick *I accept* → *Next*.
4. **Install type**: choose **"Custom: Install Windows only"** (clean install, not *Upgrade*).
5. **Disk**: you see an unallocated 60 GB disk.
   - If it is **empty** → select it → *Next* (Windows creates the partitions itself).
   - ⚠️ If the disk **does not appear**: it's the KVM driver. Click *Load driver*, point to the
     `virtio-win` ISO (mount it as a second CD in virt-manager), folder `amd64\2k22` → load, the disk appears.
6. **Installation** → the VM copies files and **reboots several times** (~5–10 min).
7. **Administrator password**: choose a **strong** one (Windows requires upper+lower+digit, e.g.
   `<ChooseAStrongPassword>`). Note it in your lab logbook.
8. **Logon**: `Ctrl+Alt+Del` (in virt-manager: *Send Key → Ctrl+Alt+Del*) → enter the password →
   **you're on the desktop**. 🎉

### First things to do at the very first boot (before AD)

In order, once on the desktop:
1. **Install the KVM drivers/tools** if network or mouse are flaky: mount `virtio-win.iso`, run
   `virtio-win-guest-tools.exe` → reboot.
2. **Check networking**: open *PowerShell (admin)* → `Get-NetAdapter` (the interface must be *Up*)
   and `ping 192.168.122.1` (the virbr0 gateway).
3. **Disable sleep** (or the VM dozes off during scans): *Settings → Power → Never*.
4. **(host↔VM copy-paste)** install spice-guest-tools (see box below) — saves retyping `vulnad.ps1`.

Only then → **§4 (DC promotion)**.

### Host ↔ VM copy-paste (SPICE) — handy for pasting `vulnad.ps1`

1. **virt-manager**: Display = `Spice server`, Video = `QXL`/`Virtio`, and a **`spicevmc` Channel**
   (`com.redhat.spice.0`). Add via *Add Hardware → Channel → spicevmc* if missing.
2. **In Windows**: install spice-guest-tools then **reboot**:
   `https://www.spice-space.org/download/windows/spice-guest-tools/spice-guest-tools-latest.exe`
3. Access the VM **via the virt-manager console** (SPICE, not RDP/VNC) → `Ctrl+C`/`Ctrl+V` work both ways.

## 4. Prepare the DC (in the VM, admin PowerShell)

```powershell
# Static IP (adapt to your virbr0 network; the gateway is usually 192.168.122.1)
# First get the interface index: Get-NetAdapter
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.122.50 -PrefixLength 24 -DefaultGateway 192.168.122.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 127.0.0.1

# Rename + install the AD DS role
Rename-Computer -NewName "DC01" -Restart
```
After reboot, promote to a domain controller (creates the forest):
```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Import-Module ADDSDeployment
Install-ADDSForest -DomainName "sevenkingdoms.local" -DomainNetbiosName "SEVENKINGDOMS" `
  -InstallDns -Force
# The VM reboots. You now have a DC.
```

## 5. Make the lab "attackable" (lab DC only)

```powershell
# disable real-time Defender + firewall (LAB ONLY)
Set-MpPreference -DisableRealtimeMonitoring $true
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
Set-ExecutionPolicy Bypass -Scope Process -Force
```

## 6. Run vulnerable-AD

> ⚠️ Run **on the DC** (the domain must already exist — §4 done). The script needs the AD PowerShell
> module, present on a DC.

**Transfer the script (HTTP method, most reliable)** — on **Kali**, in this `setup/` folder:
```bash
python3 -m http.server 8000 --bind 192.168.122.1      # leave it running
```
Then **in the VM** (admin PowerShell) — download, load and run:
```powershell
cd $env:USERPROFILE
Invoke-WebRequest http://192.168.122.1:8000/vulnad.ps1 -OutFile vulnad.ps1 -UseBasicParsing
Set-ExecutionPolicy Bypass -Scope Process -Force
. .\vulnad.ps1                                         # dot-source (NOT Import-Module: it is not a module)
Invoke-VulnAD -UsersLimit 100 -DomainName "sevenkingdoms.local"
```
> `Import-Module .\vulnad.ps1` fails ("module not found"): a `.ps1` is loaded by **dot-sourcing**
> (`. .\vulnad.ps1`), which defines the `Invoke-VulnAD` function in the session.

The script creates users, groups, abusable ACLs, kerberoastable SPNs, AS-REP accounts, weak passwords, etc.

## 7. ✅ Attack from Kali (host)

```bash
# reachability
ping -c2 192.168.122.50
sudo sh -c 'echo "192.168.122.50  dc01.sevenkingdoms.local sevenkingdoms.local" >> /etc/hosts'

# starting enum (some accounts use the script default password: Changeme123!)
nxc smb 192.168.122.50 -u <user> -p 'Changeme123!' --shares
nxc ldap 192.168.122.50 -u <user> -p 'Changeme123!' --bloodhound --collection All --dns-server 192.168.122.50
```
→ BloodHound: import, mark owned accounts, trace paths to Domain Admin.
**Each exploited weakness →** record it, with its MITRE ID, in the kill-chain report
([`../report/`](../report/)) and the audit writeup ([`../audit/audit-report.md`](../audit/audit-report.md)).

---

## Troubleshooting

| Symptom | Lead |
|---------|------|
| Kali can't ping the VM | check the VM is on the `default` network (virbr0); `ip a show virbr0` on Kali |
| No network/disk in the VM | install the **VirtIO drivers** (`virtio-win` ISO) or switch the NIC model to `e1000e` |
| `Install-ADDSForest` fails | Administrator password too weak? check the machine name (DC01) and that the reboot happened |
| Attacks don't "land" | Defender/firewall still active → redo §5 |

## Next step

DA reached + findings recorded → **hardening (ANSSI/CIS)** then **PingCastle/Purple Knight audit** →
see [`../audit/`](../audit/).
