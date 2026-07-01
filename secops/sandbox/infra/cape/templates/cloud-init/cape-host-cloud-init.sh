#!/usr/bin/env bash
set -euxo pipefail

export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get install -y \
  git \
  curl \
  wget \
  python3 \
  python3-pip \
  qemu-kvm \
  libvirt-daemon-system \
  libvirt-clients \
  bridge-utils \
  iptables \
  tcpdump

if ! id -u cape >/dev/null 2>&1; then
  useradd -m -s /bin/bash cape
fi

usermod -aG kvm,libvirt cape

if [ ! -d /opt/CAPEv2 ]; then
  git clone --depth 1 https://github.com/kevoreilly/CAPEv2.git /opt/CAPEv2
fi

chown -R cape:cape /opt/CAPEv2

mkdir -p /opt/cape-tools
cd /opt/cape-tools

if [ ! -f cape2.sh ]; then
  curl -fsSL https://raw.githubusercontent.com/kevoreilly/CAPEv2/master/installer/cape2.sh -o cape2.sh
fi

chmod a+x cape2.sh

# Install the CAPE base services during first boot so the host is application-ready.
./cape2.sh base cape | tee /var/log/cape-bootstrap.log

python3 - <<'EOF'
from pathlib import Path

path = Path("/opt/CAPEv2/modules/machinery/physical.py")
text = path.read_text()

text = text.replace(
    '        if self.options.fog.hostname == "none":\n            return\n',
    '        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:\n            return\n',
)

text = text.replace(
    '            if status == self.STOPPED:\n                # Send a Wake On Lan message (if we\'re using FOG).\n                self.wake_on_lan(machine.label)\n',
    '            if status == self.STOPPED:\n                # In the Azure PoC we may run a single always-on worker without FOG.\n                if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:\n                    log.warning("Machine %s is offline and FOG is disabled; leaving it stopped for now", machine.label)\n                else:\n                    self.wake_on_lan(machine.label)\n',
)

text = text.replace(
    '        try:\n            searchURL = f"http://{self.options.fog.hostname}/fog/task/active"\n',
    '        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:\n            return True\n\n        try:\n            searchURL = f"http://{self.options.fog.hostname}/fog/task/active"\n',
)

text = text.replace(
    '        machine = self._get_machine(label)\n\n        r_hosts = requests.get(f"http://{self.options.fog.hostname}/fog/host", headers=headers, verify=False)\n',
    '        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:\n            log.warning("FOG disabled; skipping Wake-on-LAN for %s", label)\n            return\n\n        machine = self._get_machine(label)\n\n        r_hosts = requests.get(f"http://{self.options.fog.hostname}/fog/host", headers=headers, verify=False)\n',
)

path.write_text(text)
EOF

cat <<'EOF' >/usr/local/sbin/cape-host-network.sh
#!/usr/bin/env bash
set -euo pipefail

# In the Azure PoC, detonation subnet egress is routed to the CAPE host NIC.
# Enable kernel forwarding and MASQUERADE so guests can reach the internet
# through the host's investigation-side NIC.
sysctl -w net.ipv4.ip_forward=1 >/dev/null

iptables -t nat -C POSTROUTING -s 10.80.10.0/24 -o eth0 -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s 10.80.10.0/24 -o eth0 -j MASQUERADE

iptables -C FORWARD -i eth1 -o eth0 -s 10.80.10.0/24 -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i eth1 -o eth0 -s 10.80.10.0/24 -j ACCEPT

iptables -C FORWARD -i eth0 -o eth1 -d 10.80.10.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -i eth0 -o eth1 -d 10.80.10.0/24 -m state --state RELATED,ESTABLISHED -j ACCEPT
EOF

chmod 0755 /usr/local/sbin/cape-host-network.sh

cat <<'EOF' >/etc/sysctl.d/99-cape-host-network.conf
net.ipv4.ip_forward = 1
EOF

cat <<'EOF' >/etc/systemd/system/cape-host-network.service
[Unit]
Description=Enable Azure PoC forwarding for CAPE detonation subnet
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cape-host-network.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now cape-host-network.service

cat <<'EOF' >/opt/cape-tools/browser-baseline-exclusions.json
{
  "signatureExclusions": [
    "stealth_network",
    "antivm_checks_available_memory",
    "queries_keyboard_layout",
    "antidebug_setunhandledexceptionfilter",
    "stealth_timeout",
    "language_check_registry",
    "privilege_elevation_check",
    "registers_vectored_exception_handler",
    "creates_suspended_process",
    "reads_memory_remote_process",
    "enumerates_running_processes",
    "antisandbox_unhook",
    "query_fips_reconnaissance",
    "mountpoints_volume_discovery",
    "discover_registry_mount_points",
    "deletes_executed_files"
  ],
  "lowSignalSignatures": [
    "network_icmp"
  ],
  "infrastructureIpPrefixes": [
    "4.207.",
    "4.208.",
    "20.",
    "52.112.",
    "52.120.",
    "52.123.",
    "52.168.",
    "52.178.",
    "52.182.",
    "13.89.",
    "51.105.",
    "51.116.",
    "104.99.",
    "104.208.",
    "135.233.",
    "135.236.",
    "57.128.",
    "57.153.",
    "150.171.",
    "204.79.197.",
    "172.211.",
    "140.248.",
    "48.192.",
    "48.200.",
    "48.209.",
    "168.63.129.",
    "169.254.169.",
    "40.126.",
    "64.233.",
    "142.250.",
    "142.251.",
    "192.178.",
    "108.177.",
    "172.217.",
    "216.239.",
    "216.58.",
    "34.104.",
    "34.143.",
    "2.18.",
    "2.19.",
    "2.21.",
    "23.33.",
    "23.220.",
    "72.145.",
    "72.153.",
    "84.53.",
    "92.122.",
    "88.221.",
    "104.85.",
    "104.97.",
    "18.239."
  ]
}
EOF

python3 - <<'EOF'
import json
from pathlib import Path

data = json.loads(Path("/opt/cape-tools/browser-baseline-exclusions.json").read_text())
sigs = ",".join(data["signatureExclusions"])
Path("/opt/cape-tools/browser-baseline-exclusions.env").write_text(
    f'CAPE_BROWSER_BASELINE_EXCLUDE_SIGS="{sigs}"\n'
    f'CAPE_BROWSER_BASELINE_CUSTOM="baseline_excluded={sigs}"\n'
)
EOF

cat <<'EOF' >/opt/cape-tools/submit-browser-url.sh
#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <url> [cape-api-url]" >&2
  exit 2
fi

URL="$1"
CAPE_API_URL="${2:-${CAPE_API_URL:-http://127.0.0.1:8000}}"
. /opt/cape-tools/browser-baseline-exclusions.env

curl -fsS \
  -F "url=$URL" \
  -F "package=chrome" \
  -F "options=exclude_sigs=$CAPE_BROWSER_BASELINE_EXCLUDE_SIGS" \
  -F "custom=$CAPE_BROWSER_BASELINE_CUSTOM" \
  "$CAPE_API_URL/apiv2/tasks/create/url/"
EOF

chmod 0755 /opt/cape-tools/submit-browser-url.sh

cat <<'NOTE' >/etc/motd
CAPE host bootstrap complete.
Next steps:
1) Configure Azure machinery credentials in CAPE az.conf.
2) Build/publish a Windows guest image and set CAPE worker image value.
3) Validate CAPE networking and API listener on port 8000.
4) Deploy SOC Monitor after CAPE host validation.
NOTE
