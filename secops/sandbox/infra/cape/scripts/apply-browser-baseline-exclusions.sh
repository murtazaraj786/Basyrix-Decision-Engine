#!/usr/bin/env bash
set -euo pipefail

SOURCE_JSON="${1:-$(dirname "$0")/../browser-baseline-exclusions.json}"
CAPE_TOOLS_DIR="${CAPE_TOOLS_DIR:-/opt/cape-tools}"
CAPE_API_URL="${CAPE_API_URL:-http://127.0.0.1:8000}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script with sudo."
  exit 1
fi

if [ ! -f "$SOURCE_JSON" ]; then
  SOURCE_JSON="/tmp/browser-baseline-exclusions.json"
  cat >"$SOURCE_JSON" <<'JSON'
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
JSON
fi

install -d -m 0755 "$CAPE_TOOLS_DIR"
install -m 0644 "$SOURCE_JSON" "$CAPE_TOOLS_DIR/browser-baseline-exclusions.json"

python3 - "$CAPE_TOOLS_DIR/browser-baseline-exclusions.json" >"$CAPE_TOOLS_DIR/browser-baseline-exclusions.env" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
sigs = ",".join(data["signatureExclusions"] + data.get("lowSignalSignatures", []))
print(f'CAPE_BROWSER_BASELINE_EXCLUDE_SIGS="{sigs}"')
print(f'CAPE_BROWSER_BASELINE_CUSTOM="baseline_excluded={sigs}"')
PY

cat >"$CAPE_TOOLS_DIR/submit-browser-url.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <url> [cape-api-url]" >&2
  exit 2
fi

URL="$1"
CAPE_API_URL="${2:-${CAPE_API_URL:-http://127.0.0.1:8000}}"
BASELINE_ENV="${BASELINE_ENV:-/opt/cape-tools/browser-baseline-exclusions.env}"

if [ ! -f "$BASELINE_ENV" ]; then
  echo "Missing $BASELINE_ENV; run apply-browser-baseline-exclusions.sh first." >&2
  exit 1
fi

. "$BASELINE_ENV"

curl -fsS \
  -F "url=$URL" \
  -F "package=chrome" \
  -F "options=exclude_sigs=$CAPE_BROWSER_BASELINE_EXCLUDE_SIGS" \
  -F "custom=$CAPE_BROWSER_BASELINE_CUSTOM" \
  "$CAPE_API_URL/apiv2/tasks/create/url/"
EOF

chmod 0755 "$CAPE_TOOLS_DIR/submit-browser-url.sh"

cat >"$CAPE_TOOLS_DIR/README-browser-baseline-exclusions.txt" <<'EOF'
Chrome/Edge baseline exclusions for CAPE browser-driven URL and HTML analysis.

Use /opt/cape-tools/submit-browser-url.sh for direct CAPE submissions so browser
launch noise is passed to CAPE through the native exclude_sigs task option. The
JSON file is retained on the host image for tooling that needs the same list.
EOF

echo "Installed CAPE browser baseline exclusions under $CAPE_TOOLS_DIR"

PATCH_SCRIPT="$(dirname "$0")/patch-cape-browser-baseline.py"
if [ -f "$PATCH_SCRIPT" ] && [ -d /opt/CAPEv2 ]; then
  python3 "$PATCH_SCRIPT"
fi
