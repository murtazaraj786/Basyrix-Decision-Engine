#!/usr/bin/env bash
set -euo pipefail

CAPE_DIR="${CAPE_DIR:-/opt/CAPEv2}"
CONF_DIR="$CAPE_DIR/conf"
VM_NAME="${VM_NAME:-win10-cape}"
GUEST_IP="${GUEST_IP:-192.168.56.101}"
RESULTSERVER_IP="${RESULTSERVER_IP:-192.168.56.1}"
RESULTSERVER_PORT="${RESULTSERVER_PORT:-2042}"
VBOX_INTERFACE="${VBOX_INTERFACE:-vboxnet0}"
SNAPSHOT_NAME="${SNAPSHOT_NAME:-Snapshot1}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo."
  exit 1
fi

if [ ! -d "$CONF_DIR" ]; then
  echo "CAPE config directory not found: $CONF_DIR"
  exit 1
fi

backup_suffix="$(date +%Y%m%d%H%M%S)"
cp "$CONF_DIR/cuckoo.conf" "$CONF_DIR/cuckoo.conf.bak-$backup_suffix"
cp "$CONF_DIR/virtualbox.conf" "$CONF_DIR/virtualbox.conf.bak-$backup_suffix"
cp "$CONF_DIR/auxiliary.conf" "$CONF_DIR/auxiliary.conf.bak-$backup_suffix"

python3 - <<PY
from pathlib import Path

conf_dir = Path("$CONF_DIR")
vm_name = "$VM_NAME"
guest_ip = "$GUEST_IP"
resultserver_ip = "$RESULTSERVER_IP"
resultserver_port = "$RESULTSERVER_PORT"
vbox_interface = "$VBOX_INTERFACE"
snapshot_name = "$SNAPSHOT_NAME"

def replace_line(path, prefix, replacement):
    lines = path.read_text().splitlines()
    for index, line in enumerate(lines):
        if line.startswith(prefix):
            lines[index] = replacement
            path.write_text("\\n".join(lines) + "\\n")
            return
    raise SystemExit(f"Missing setting {prefix!r} in {path}")

cuckoo = conf_dir / "cuckoo.conf"
replace_line(cuckoo, "machinery =", "machinery = virtualbox")
replace_line(cuckoo, "ip =", f"ip = {resultserver_ip}")
replace_line(cuckoo, "port =", f"port = {resultserver_port}")

virtualbox = conf_dir / "virtualbox.conf"
text = virtualbox.read_text()
text = text.replace("mode = gui", "mode = headless")
text = text.replace("machines = cuckoo1", f"machines = {vm_name}")
text = text.replace("[cuckoo1]", f"[{vm_name}]")
text = text.replace("label = cuckoo1", f"label = {vm_name}")
text = text.replace("ip = 192.168.56.101", f"ip = {guest_ip}")
text = text.replace("# snapshot = Snapshot1", f"snapshot = {snapshot_name}")
text = text.replace("# interface = vboxnet0", f"interface = {vbox_interface}")
text = text.replace("# resultserver_ip = 192.168.56.1", f"resultserver_ip = {resultserver_ip}")
text = text.replace("# resultserver_port = 2042", f"resultserver_port = {resultserver_port}")
virtualbox.write_text(text)

auxiliary = conf_dir / "auxiliary.conf"
replace_line(auxiliary, "interface =", f"interface = {vbox_interface}")
PY

chown cape:cape "$CONF_DIR/cuckoo.conf" "$CONF_DIR/virtualbox.conf" "$CONF_DIR/auxiliary.conf"

echo "Configured CAPE for VirtualBox:"
grep -nE "^(machinery|ip|port|mode|machines|label|snapshot|interface|resultserver_ip|resultserver_port)" \
  "$CONF_DIR/cuckoo.conf" "$CONF_DIR/virtualbox.conf" "$CONF_DIR/auxiliary.conf"
