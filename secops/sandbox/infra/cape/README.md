# CAPE Local Testing With VirtualBox

## Azure PoC Infrastructure Option

This repository now also supports CAPE cloud-oriented Azure primitives through `infra/main.bicep` when `DEPLOY_CAPE=true` in `.env`.

Provisioned resources include:

- CAPE host VM (Ubuntu) with dual NICs (API + guest-routing)
- Guest subnet route table forcing detonation subnet egress through CAPE host
- Worker VM Scale Set for guest workers (from your Shared Image Gallery image)
- Optional CAPE machinery RBAC assignments (Contributor on RG + Reader on VNet)

Use this folder for local VirtualBox testing workflows and use root deployment scripts for Azure PoC deployments.

This folder contains a local lab setup for CAPE Sandbox using VirtualBox.

The recommended CAPE host is GNU/Linux. On this Windows workstation, the practical VirtualBox layout is:

1. Windows host runs VirtualBox.
2. An Ubuntu LTS VM runs the CAPE host services.
3. A Windows analysis VM is created inside that Ubuntu CAPE host VM.

CAPE recommends KVM for stronger anti-VM posture and performance, but the scripts here keep the VirtualBox path explicit because that is what is available locally.

## Files

- `scripts/check-virtualbox.ps1` checks local Windows VirtualBox installation, host-only interfaces, and VMs.
- `scripts/setup-hostonly.ps1` creates/configures a VirtualBox host-only network on the Windows host.
- `scripts/create-cape-host-vm.ps1` creates the Ubuntu CAPE host VM shell in VirtualBox.
- `scripts/reset-cape-host-known-good.ps1` deletes/recreates the CAPE host VM from the known-good baseline.
- `scripts/start-cape-host-unattended.ps1` downloads Ubuntu Server and starts an unattended host install.
- `scripts/wait-cape-host-ready.ps1` waits until the installed Ubuntu host is reachable over SSH.
- `scripts/install-cape-over-ssh.ps1` copies the CAPE helper files into the Ubuntu VM and runs the CAPE installer over SSH.
- `scripts/install-cape-host.sh` runs inside the Ubuntu CAPE host VM to install CAPE dependencies and CAPE itself.
- `scripts/create-win10-cape-vm.sh` creates the nested Windows analysis VM shell inside the Ubuntu CAPE host.
- `scripts/install-win10-cape-from-iso.sh` attaches an official Windows 10 ISO and starts a VirtualBox unattended install.
- `scripts/copy-and-install-win10-iso.ps1` verifies a downloaded Windows 10 ISO, copies it into Ubuntu, and starts the nested install.
- `scripts/disable-hyperv-vbs-for-virtualbox.ps1` disables host Hyper-V/VBS settings that can block nested VT-x for the Ubuntu CAPE VM.
- `scripts/enable-hyperv-vbs-common.ps1` restores common Hyper-V/VBS settings later.
- `templates/custom-conf/` contains starter CAPE custom configuration overrides for a single VirtualBox analysis VM.
- `templates/windows-guest/guest-hardening.cmd` contains Windows guest commands that reduce noisy services.

## 1. Check Windows VirtualBox

From this repo root in PowerShell:

```powershell
.\infra\cape\scripts\check-virtualbox.ps1
```

If VirtualBox is installed but not on PATH, the script uses `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe`.

## 2. Create The Windows Host-Only Network

```powershell
.\infra\cape\scripts\setup-hostonly.ps1
```

Defaults:

- Host IP: `192.168.56.1`
- Netmask: `255.255.255.0`
- DHCP: disabled

Attach the Ubuntu CAPE host VM to this host-only network and enable nested virtualization in the Ubuntu VM settings.

If the Ubuntu VM already exists, nested virtualization can also be enabled from PowerShell:

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm "<ubuntu-vm-name>" --nested-hw-virt on
```

Create the Ubuntu CAPE host VM shell:

```powershell
.\infra\cape\scripts\create-cape-host-vm.ps1
```

To attach an Ubuntu ISO during creation:

```powershell
.\infra\cape\scripts\create-cape-host-vm.ps1 -IsoPath "C:\path\to\ubuntu.iso"
```

Known-good local baseline:

- Ubuntu Server `24.04.4 LTS`
- VM name: `cape-host-ubuntu`
- User: `capeadmin`
- Password: `CapeLab2026`
- SSH: `127.0.0.1:2222`
- ISO: official `ubuntu-24.04.4-live-server-amd64.iso`
- Integrity: verified against official `SHA256SUMS`
- Install mode: offline during Ubuntu install to avoid installer security-update stalls; NAT is reconnected by the wait script.

Reset and start from the unattended baseline:

```powershell
.\infra\cape\scripts\reset-cape-host-known-good.ps1 -Force
```

The verified known-good route is the manual installer path:

```powershell
.\infra\cape\scripts\reset-cape-host-manual.ps1 -Force
```

When the Ubuntu installer opens, use:

- User: `capeadmin`
- Password: `CapeLab2026`
- Install OpenSSH server: yes
- Do not install Ubuntu Pro during the base install

After installation, detach the ISO and boot from disk. SSH should work with:

```powershell
ssh capeadmin@127.0.0.1 -p 2222
```

Wait for the installed Ubuntu host to become reachable:

```powershell
.\infra\cape\scripts\wait-cape-host-ready.ps1
```

Start only the unattended Ubuntu install. The helper defaults to Ubuntu Server 24.04.4 LTS:

```powershell
.\infra\cape\scripts\start-cape-host-unattended.ps1
```

The script writes VM credentials to `infra/cape/.local/cape-host-credentials.txt`, which is ignored by git.

## 3. Prepare The Ubuntu CAPE Host VM

Inside Ubuntu:

```bash
sudo apt update
sudo apt install -y git curl wget python3 python3-pip
```

Copy this folder into the Ubuntu VM, then run:

```bash
cd infra/cape
chmod +x scripts/install-cape-host.sh
sudo ./scripts/install-cape-host.sh
```

To also install the VirtualBox Extension Pack inside Ubuntu, run with `INSTALL_VBOX_EXT_PACK=1`. The base script leaves it out because the package can trigger an interactive license prompt and it is not required for the initial CAPE host-only snapshot workflow.

Reboot Ubuntu when the install script finishes.

Or, after the unattended VM has finished installing and SSH is reachable:

```powershell
.\infra\cape\scripts\install-cape-over-ssh.ps1
```

## 4. Prepare The Windows Analysis Guest

Inside the Ubuntu CAPE host VM, create a Windows 10 analysis VM in VirtualBox.

Nested VirtualBox requires the Ubuntu CAPE VM to see Intel `vmx`/VT-x. If Windows host VBS/Hyper-V is active, Ubuntu may report no hardware virtualization and the nested guest may fail with `VT-x is not available (VERR_VMX_NO_VMX)`. To disable the common blockers from an elevated PowerShell session:

```powershell
.\infra\cape\scripts\disable-hyperv-vbs-for-virtualbox.ps1
```

Reboot Windows after running it. To restore common Hyper-V/VBS settings later:

```powershell
.\infra\cape\scripts\enable-hyperv-vbs-common.ps1
```

Avoid random "lite" Windows ISOs for this lab. Use official Microsoft media, then slim the guest after install. The current recommended image is:

- Windows 10 2023 Update, Version 22H2, multi-edition ISO
- Official download: https://www.microsoft.com/software-download/windows10ISO
- English 64-bit SHA256: `A6F470CA6D331EB353B815C043E327A347F594F37FF525F17764738FE812852E`
- English International 64-bit SHA256: `EDC53C5C5FE6926DEA23FC3E884FBCF78CC2B9E76364BE968F806FC6D42B59D2`

Microsoft notes that Windows 10 stopped receiving free security updates after October 14, 2025, so keep this guest isolated for malware-analysis lab use.

The Microsoft Software Download landing page also lists Windows 7, but that link currently goes to the Windows 7 lifecycle page rather than an ISO download. Windows 7 mainstream support ended January 13, 2015, extended support ended January 14, 2020, and the final Extended Security Update year ended January 10, 2023. Use Windows 7 only if you already have legitimate install media and a reason to test that older target.

Suggested lab defaults:

- VM name: `win10-cape`
- Snapshot name: `Snapshot1`
- Guest static IP: `192.168.56.101`
- Host/result server IP: `192.168.56.1`
- Network mode: host-only
- User: `capeuser`
- Password: `CapeGuest2026`

Create the VM shell inside Ubuntu:

```bash
chmod +x ~/create-win10-cape-vm.sh
~/create-win10-cape-vm.sh
```

After downloading the official ISO, copy it into Ubuntu and verify the hash:

```bash
sha256sum ~/Win10_22H2_English_x64.iso
```

Attach the ISO and start the unattended install:

```bash
ISO_PATH=~/Win10_22H2_English_x64.iso ./scripts/install-win10-cape-from-iso.sh
```

From Windows, the helper can do the verify/copy/install flow in one step after the ISO is downloaded:

```powershell
.\infra\cape\scripts\copy-and-install-win10-iso.ps1 -IsoPath "$env:USERPROFILE\Downloads\Win10_22H2_English_x64.iso"
```

If you chose a different official Windows 10 language, use `-SkipHashCheck` after confirming the SHA256 value on Microsoft's download page.

Install Python in the Windows guest, copy CAPE `agent/agent.py` to the guest, run it elevated, and test from the Ubuntu host:

```bash
curl http://192.168.56.101:8000
```

Before snapshotting, run the guest hardening commands from `templates/windows-guest/guest-hardening.cmd` in an elevated Windows command prompt where appropriate.

Take the VirtualBox snapshot while the Windows guest is fully booted and the CAPE agent is running:

```bash
VBoxManage snapshot "win10-cape" take "Snapshot1" --pause
VBoxManage controlvm "win10-cape" poweroff
VBoxManage snapshot "win10-cape" restorecurrent
```

## 5. Apply CAPE Config Templates

After CAPE is installed at `/opt/CAPEv2`, copy the templates:

```bash
sudo mkdir -p /opt/CAPEv2/custom/conf
sudo cp templates/custom-conf/*.conf /opt/CAPEv2/custom/conf/
sudo chown -R cape:cape /opt/CAPEv2/custom/conf
```

Review the values before starting CAPE:

- `custom/conf/cuckoo.conf`: sets `machinery = virtualbox` and result server binding.
- `custom/conf/virtualbox.conf`: defines the `win10-cape` VM, static IP, and snapshot.
- `custom/conf/auxiliary.conf`: points tcpdump at the host-only interface.
- `custom/conf/routing.conf`: starts with isolated/drop routing.

## 6. Start And Verify

```bash
sudo systemctl restart cape.service cape-processor.service cape-web.service cape-rooter.service
sudo journalctl -u cape.service -n 80 --no-pager
sudo journalctl -u cape-web.service -n 80 --no-pager
```

Open the CAPE web UI from the host network if exposed by your Ubuntu VM, usually:

```text
http://<ubuntu-cape-host-ip>:8000
```

Current local VirtualBox lab URL from Windows:

```text
http://127.0.0.1:18000/
```

Port `8000` may already be used by another local service on Windows, so the VirtualBox NAT forward uses host port `18000` for CAPE.

The CAPE host is configured for a future VirtualBox guest:

- VM name: `win10-cape`
- Snapshot: `Snapshot1`
- Guest IP: `192.168.56.101`
- Host/result server IP: `192.168.56.1`
- CAPE host-only interface inside Ubuntu: `vboxnet0`

## Sources

- CAPE official installation docs: https://capev2.readthedocs.io/en/latest/installation
- CAPE host install docs: https://capev2.readthedocs.io/en/latest/installation/host/installation.html
- CAPE guest networking docs: https://capev2.readthedocs.io/en/latest/installation/guest/network.html
- CAPE guest agent docs: https://capev2.readthedocs.io/en/latest/installation/guest/agent.html
- CAPE VirtualBox snapshot docs: https://capev2.readthedocs.io/en/latest/installation/guest/saving.html
- NetbyteSEC VirtualBox walkthrough: https://notes.netbytesec.com/2020/12/cape-sandbox-installation-from-0-to-hero.html
