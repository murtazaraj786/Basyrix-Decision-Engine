#!/usr/bin/env bash
set -euo pipefail

cat >&2 <<'EOF'
Refusing to disable CAPE signatures globally.

Use the scoped tooling instead:
  infra/cape/scripts/apply-browser-baseline-exclusions.sh
  infra/cape/scripts/install-custom-url-signatures.sh

Those paths keep Chrome/Edge baseline noise scoped to browser URL/HTML tasks and
leave executable, script, document, and general CAPE detections enabled.
EOF

exit 2
