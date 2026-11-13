# SecOps ingest key

One shared secret lets Basyrix services post alerts and workflow results into the SecOps portal
(`secops.basyrix.com`, Worker `secops-portal`) on `/ingest/torq/*`. No Torq account is involved: the
name is from the first planned caller and is kept so no Worker has to be re-provisioned under a new name.

| Worker | Secret | Role |
| --- | --- | --- |
| `secops-portal` | `TORQ_INGEST_API_KEY` | Checks it. Also accepts `TORQ_INGEST_API_KEY_NEXT` while a rotation is in progress. |
| `secops-api` | `SOC_MONITOR_INGEST_API_KEY` | Sends Decision Engine workflow results |
| `spyshield-api` | `SECOPS_INGEST_KEY` | Sends Shield detections and retro-hunt hits |
| `spyshield-business-api` | `SECOPS_INGEST_KEY` | Sends fleet (Shield for Business) detections |

The portal compares keys in constant time (SHA-256 of both sides, then a full XOR) and fails closed
when no key is set. `POST /ingest/torq/verify` checks a key and writes nothing.

## Rotation

`scripts/rotate-secops-ingest-key.sh` mints a new 256-bit key and moves every holder to it without a
moment where a sender is rejected:

1. Stage it on the portal as `TORQ_INGEST_API_KEY_NEXT` (the portal now accepts old and new).
2. Prove the portal accepts it: `POST /ingest/torq/verify` on the portal's workers.dev hostname
   (`secops-portal.basyrix.workers.dev`), retried for up to 10 minutes while a portal deploy lands. On
   timeout the staged key is removed and **no sender is touched**.
3. Move `secops-api`, `spyshield-api` and `spyshield-business-api` to the new key.
4. Promote it to `TORQ_INGEST_API_KEY`, prove it again, delete `TORQ_INGEST_API_KEY_NEXT`.

The key is never printed or stored outside Cloudflare (it is masked in Actions logs). Secrets are written
through the Cloudflare API, which never prompts.

`deploy-shield.yml` runs it with `--if-needed` on every Shield for Business deploy: it rotates only when a
holder is missing its secret or a previous run left `TORQ_INGEST_API_KEY_NEXT` behind (an interrupted
rotation). To rotate on demand, run **Deploy Shield** manually with **rotate_ingest_key** ticked.

Limits:

- A rerun after an interruption mints a fresh key. Senders the interrupted run had already moved are
  rejected between steps 1 and 3 of the rerun (seconds), so "no gap" holds for a clean run only.
- The script cannot read secret values, so `--if-needed` trusts that holders which have the secret hold
  the same value. If you suspect drift, rotate on demand.
- Why workers.dev: basyrix.com is on Cloudflare's Free plan with Bot Fight Mode on, which challenges
  GitHub runners (and any other non-browser caller) and cannot be exempted per path on Free. The first
  production run (2026-11-13) aborted safely on exactly that: every check got `cf-mitigated: challenge`.
  The portal's workers.dev hostname answers only `POST /ingest/torq/verify` (a host guard in
  `secops/soc-monitor/worker/src/index.ts` returns 404 for everything else there), so it is not a way
  around the zone's WAF or bot protection.
- The same challenge blocks external machine callers of `secops.basyrix.com/ingest/*` (a SIEM/SOAR) and
  curl users of `atlas.basyrix.com/api/*`. `scripts/cloudflare-edge-rules.mjs` (manual workflow
  **Cloudflare edge rules**) holds the skip rule that fixes both, but it only takes effect once the zone
  is on Pro or above, where Bot Fight Mode becomes Super Bot Fight Mode and can be skipped.
