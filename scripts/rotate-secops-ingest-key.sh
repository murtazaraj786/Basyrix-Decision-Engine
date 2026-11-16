#!/usr/bin/env bash
# Rotates the SecOps ingest key: the shared secret the SecOps portal checks on /ingest/torq/* and
# that every sender holds. No Torq account is involved; the name is historical.
#
#   Worker                   Secret name                    Role
#   secops-portal            TORQ_INGEST_API_KEY            checks it (plus *_NEXT during a rotation)
#   secops-api               SOC_MONITOR_INGEST_API_KEY     sends workflow results
#   spyshield-api            SECOPS_INGEST_KEY              sends Shield detections
#   spyshield-business-api   SECOPS_INGEST_KEY              sends fleet detections
#
# Order, so no sender is ever rejected:
#   1. stage the new key as TORQ_INGEST_API_KEY_NEXT on the portal (it accepts both)
#   2. prove the portal accepts it (POST /ingest/torq/verify, retried while a portal deploy lands);
#      on timeout, remove the staged key and stop with every sender untouched
#   3. move every sender to the new key
#   4. promote it to TORQ_INGEST_API_KEY, prove it again, delete *_NEXT
# The key is generated here, held only in this process and Cloudflare, and never printed.
#
# Usage: rotate-secops-ingest-key.sh [--if-needed]
#   --if-needed  rotate only when a holder is missing its secret or a previous run left *_NEXT
#                behind (interrupted rotation); otherwise do nothing.
# Env: CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID
#      SECOPS_VERIFY_URL (default https://secops-portal.basyrix.workers.dev/ingest/torq/verify: the portal's
#        workers.dev hostname, which answers only this check. secops.basyrix.com is behind Bot Fight
#        Mode, which challenges GitHub runners and cannot be skipped on the Free plan.)
#      CF_API_BASE (default https://api.cloudflare.com/client/v4), VERIFY_TIMEOUT_S (default 600)
set -euo pipefail

: "${CLOUDFLARE_API_TOKEN:?}" "${CLOUDFLARE_ACCOUNT_ID:?}"
API="${CF_API_BASE:-https://api.cloudflare.com/client/v4}/accounts/${CLOUDFLARE_ACCOUNT_ID}/workers/scripts"
VERIFY_URL="${SECOPS_VERIFY_URL:-https://secops-portal.basyrix.workers.dev/ingest/torq/verify}"
TIMEOUT="${VERIFY_TIMEOUT_S:-600}"
PORTAL=secops-portal
SENDERS=("secops-api:SOC_MONITOR_INGEST_API_KEY" "spyshield-api:SECOPS_INGEST_KEY" "spyshield-business-api:SECOPS_INGEST_KEY")

cf() { # method path [json-body-file]
  local out
  out="$(curl --silent --show-error --fail-with-body --max-time 30 -X "$1" -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
    ${3:+-H "content-type: application/json" --data-binary "@$3"} "${API}/$2")" || { echo "Cloudflare API $1 $2 failed: $(printf '%s' "$out" | head -c 400)" >&2; return 1; }
  printf '%s' "$out"
}
names() { cf GET "$1/secrets" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s);if(!r.success)process.exit(1);console.log(r.result.map(x=>x.name).join(" "))})'; }
# Rust Shield Workers are optional until their preview/port is deployed. Once present they must
# participate in EVERY future rotation, including rotations triggered by the TypeScript deploy.
for candidate in spyshield-api-rs spyshield-business-api-rs secops-data-rs; do
  if names "$candidate" >/dev/null 2>&1; then SENDERS+=("$candidate:SECOPS_INGEST_KEY"); fi
done
has() { [[ " $(names "$1") " == *" $2 "* ]]; }
put() { # worker name value(from env var named in $3)
  local f; f="$(mktemp)"; chmod 600 "$f"
  NAME="$2" VAL="${!3}" node -e 'process.stdout.write(JSON.stringify({name:process.env.NAME,text:process.env.VAL,type:"secret_text"}))' > "$f"
  cf PUT "$1/secrets" "$f" > /dev/null || { rm -f "$f"; return 1; }
  rm -f "$f"
}
del() { cf DELETE "$1/secrets/$2" > /dev/null; }
verify() { # key-env-var -> 0 when the portal answers 200 within TIMEOUT
  local end=$((SECONDS + TIMEOUT)) code
  while :; do
    code="$(curl --silent --output /dev/null --max-time 15 --write-out '%{http_code}' -X POST -H "x-api-key: ${!1}" "$VERIFY_URL" || true)"
    [ "$code" = 200 ] && return 0
    [ $SECONDS -ge $end ] && { echo "portal did not accept the key within ${TIMEOUT}s (last status ${code})" >&2; return 1; }
    sleep 10
  done
}

if [ "${1:-}" = "--if-needed" ]; then
  reasons=()
  has "$PORTAL" TORQ_INGEST_API_KEY || reasons+=("$PORTAL has no TORQ_INGEST_API_KEY")
  has "$PORTAL" TORQ_INGEST_API_KEY_NEXT && reasons+=("a previous rotation was interrupted ($PORTAL still has TORQ_INGEST_API_KEY_NEXT)")
  for s in "${SENDERS[@]}"; do has "${s%%:*}" "${s#*:}" || reasons+=("${s%%:*} has no ${s#*:}"); done
  if [ ${#reasons[@]} -eq 0 ]; then echo "All configured holders have the ingest key; no rotation needed."; exit 0; fi
  printf 'Rotating because: %s\n' "${reasons[@]}"
fi

NEW_KEY="$(openssl rand -hex 32)"
[ -n "${GITHUB_ACTIONS:-}" ] && echo "::add-mask::$NEW_KEY"
export NEW_KEY

echo "1/4 staging the new key on $PORTAL as TORQ_INGEST_API_KEY_NEXT"
put "$PORTAL" TORQ_INGEST_API_KEY_NEXT NEW_KEY
echo "2/4 waiting for $PORTAL to accept it at $VERIFY_URL"
if ! verify NEW_KEY; then
  del "$PORTAL" TORQ_INGEST_API_KEY_NEXT || true
  echo "Aborted: no sender was changed and the staged key was removed." >&2
  exit 1
fi
echo "3/4 moving senders"
for s in "${SENDERS[@]}"; do put "${s%%:*}" "${s#*:}" NEW_KEY; echo "    ${s%%:*} (${s#*:})"; done
echo "4/4 promoting on $PORTAL"
put "$PORTAL" TORQ_INGEST_API_KEY NEW_KEY
verify NEW_KEY
del "$PORTAL" TORQ_INGEST_API_KEY_NEXT
echo "Done: the new ingest key is live on all configured Workers and the staged copy is removed."
