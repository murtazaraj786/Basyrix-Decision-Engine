#!/usr/bin/env bash
set -euo pipefail

VM_NAME="${VM_NAME:-win10-cape}"
ISO_PATH="${ISO_PATH:-}"
USER_NAME="${USER_NAME:-capeuser}"
PASSWORD="${PASSWORD:-CapeGuest2026}"
FULL_NAME="${FULL_NAME:-CAPE User}"
GUEST_HOSTNAME="${GUEST_HOSTNAME:-win10-cape.local}"
PRODUCT_KEY="${PRODUCT_KEY:-VK7JG-NPHTM-C97JM-9MPGT-3V66T}"
START_VM="${START_VM:-1}"
INSTALL_ADDITIONS="${INSTALL_ADDITIONS:-0}"
ADDITIONS_ISO_PATH="${ADDITIONS_ISO_PATH:-}"

find_additions_iso() {
  local candidate
  for candidate in \
    "$ADDITIONS_ISO_PATH" \
    "/usr/share/virtualbox/VBoxGuestAdditions.iso" \
    "/usr/share/virtualbox/VBoxGuestAdditions_$(VBoxManage -v | cut -d_ -f1).iso" \
    "/usr/lib/virtualbox/additions/VBoxGuestAdditions.iso" \
    "/opt/VirtualBox/VBoxGuestAdditions.iso" \
    "$HOME/VBoxGuestAdditions_$(VBoxManage -v | cut -d_ -f1).iso"
  do
    if [ -n "$candidate" ] && [ -f "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  return 1
}

if [ -z "$ISO_PATH" ]; then
  echo "Set ISO_PATH to the Windows 10 ISO path inside the Ubuntu CAPE host."
  echo "Example: ISO_PATH=/home/capeadmin/Win10_22H2_English_x64.iso $0"
  exit 1
fi

if [ ! -f "$ISO_PATH" ]; then
  echo "ISO not found: $ISO_PATH"
  exit 1
fi

if ! VBoxManage list vms | grep -q "\"$VM_NAME\""; then
  echo "VM not found: $VM_NAME"
  echo "Create it first with scripts/create-win10-cape-vm.sh"
  exit 1
fi

VBoxManage storageattach "$VM_NAME" \
  --storagectl "IDE" \
  --port 0 \
  --device 0 \
  --type dvddrive \
  --medium "$ISO_PATH"

install_args=(
  unattended install "$VM_NAME"
  --iso="$ISO_PATH" \
  --user="$USER_NAME" \
  --password="$PASSWORD" \
  --full-user-name="$FULL_NAME" \
  --hostname="$GUEST_HOSTNAME" \
  --country=US \
  --time-zone=UTC
)

if [ -n "$PRODUCT_KEY" ]; then
  install_args+=(--key="$PRODUCT_KEY")
fi

if [ "$INSTALL_ADDITIONS" = "1" ]; then
  if ! ADDITIONS_ISO_PATH="$(find_additions_iso)"; then
    echo "INSTALL_ADDITIONS=1 was requested, but no Guest Additions ISO was found."
    echo "Set ADDITIONS_ISO_PATH to a VBoxGuestAdditions ISO on the Ubuntu CAPE host."
    exit 1
  fi

  install_args+=(--install-additions)
  install_args+=(--additions-iso="$ADDITIONS_ISO_PATH")
fi

VBoxManage "${install_args[@]}"

if [ "$START_VM" = "1" ]; then
  VBoxManage startvm "$VM_NAME" --type headless
fi

cat <<EOF
Started unattended install for $VM_NAME.

Guest credentials:
  User: $USER_NAME
  Password: $PASSWORD

After Windows is installed, configure:
  IP: 192.168.56.101
  Netmask: 255.255.255.0
  CAPE agent: http://192.168.56.101:8000

Then take CAPE's expected snapshot:
  VBoxManage snapshot "$VM_NAME" take "Snapshot1" --pause
EOF
