#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${VM_NAME:-win10-cape}"
ISO_PATH="${ISO_PATH:-}"
DISK_MB="${DISK_MB:-51200}"
MEMORY_MB="${MEMORY_MB:-3072}"
CPUS="${CPUS:-2}"
VBOX_NET="${VBOX_NET:-vboxnet0}"
GUEST_IP="${GUEST_IP:-192.168.56.101}"
SNAPSHOT_NAME="${SNAPSHOT_NAME:-Snapshot1}"
USER_NAME="${USER_NAME:-capeuser}"
PASSWORD="${PASSWORD:-CapeGuest2026}"

if ! command -v VBoxManage >/dev/null 2>&1; then
  echo "VBoxManage not found. Run this on the Ubuntu CAPE host."
  exit 1
fi

if VBoxManage list vms | grep -q "\"$VM_NAME\""; then
  echo "VM already exists: $VM_NAME"
  exit 0
fi

vm_root="$HOME/VirtualBox VMs/$VM_NAME"
disk_path="$vm_root/$VM_NAME.vdi"
mkdir -p "$vm_root"

VBoxManage createvm --name "$VM_NAME" --ostype Windows10_64 --register
VBoxManage modifyvm "$VM_NAME" \
  --memory "$MEMORY_MB" \
  --cpus "$CPUS" \
  --vram 64 \
  --graphicscontroller vboxsvga \
  --boot1 dvd \
  --boot2 disk \
  --boot3 none \
  --boot4 none \
  --audio none \
  --clipboard disabled \
  --draganddrop disabled \
  --usb off \
  --nic1 hostonly \
  --host-only-adapter1 "$VBOX_NET" \
  --nictype1 82540EM \
  --cableconnected1 on

VBoxManage createmedium disk --filename "$disk_path" --size "$DISK_MB" --format VDI
VBoxManage storagectl "$VM_NAME" --name "SATA" --add sata --controller IntelAhci
VBoxManage storageattach "$VM_NAME" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "$disk_path"
VBoxManage storagectl "$VM_NAME" --name "IDE" --add ide

if [ -n "$ISO_PATH" ]; then
  if [ ! -f "$ISO_PATH" ]; then
    echo "ISO not found: $ISO_PATH"
    exit 1
  fi
  VBoxManage storageattach "$VM_NAME" --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium "$ISO_PATH"
else
  VBoxManage storageattach "$VM_NAME" --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium emptydrive
fi

cat <<EOF
Created $VM_NAME
Disk: $disk_path
Network: $VBOX_NET
Guest IP to configure later: $GUEST_IP
Snapshot name for CAPE: $SNAPSHOT_NAME
Suggested local user: $USER_NAME
Suggested password: $PASSWORD
EOF

if [ -n "$ISO_PATH" ]; then
  cat <<EOF

To attempt a VirtualBox unattended install:
VBoxManage unattended install "$VM_NAME" \\
  --iso="$ISO_PATH" \\
  --user="$USER_NAME" \\
  --password="$PASSWORD" \\
  --full-user-name="CAPE User" \\
  --hostname="$VM_NAME" \\
  --country=US \\
  --time-zone=UTC \\
  --install-additions \\
  --start-vm=headless
EOF
fi
