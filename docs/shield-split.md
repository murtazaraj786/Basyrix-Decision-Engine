# Shield split: consumer Worker and business Worker

Basyrix Shield now has two backends so a change to one ships without the other.

| Worker | Owns | Deploy |
| --- | --- | --- |
| `spyshield-api` | Consumer Shield: scanner, malware (AV) checks, public link checker, alerts, account data deletion, Family Shield and location (GPS), threat-intel feeds and the daily cron | `deploy-shield.yml` on `services/spyshield-api/**`; also `deploy-workers.yml` when shared auth code changes (ML-DSA ordering) |
| `spyshield-business-api` | Shield for Business: fleet enrollment, enrolled-device scan submission, webhooks, SecOps forwarding, God's Eye | Manual `deploy-shield.yml` run (input `deploy_business_api`) until the cutover below |

## How the code is shared

The business routes live in `services/spyshield-api/src/business.ts`; pieces both Workers need
(plan scoping, response shaping, account auth) are in `src/shared.ts`. `spyshield-business-api`
imports that source, so a scan is scoped, shown and authorised identically by both. Both Workers read
and write the same `spyshield` D1 database, so there is no data migration. The business Worker has
no cron: feed refresh and retro-hunt stay with `spyshield-api`.

## State today (phase 1, safe)

- `spyshield-business-api` exists, is tested (`services/spyshield-business-api/test`) and bundles with
  `wrangler deploy --dry-run`. It has `workers_dev = false`, so it is reachable only by service binding.
- Nothing is routed to it. `spyshield-api` still mounts the same business routes, so the Shield apps,
  the Android app, enrolled fleet devices and God's Eye behave exactly as before.

## Cutover (phase 2, needs the owner)

1. Provision secrets on the new Worker, from the same sources as `spyshield-api`. **Do not run
   `set-jwt-secret.yml` for this**: it generates a new `JWT_SIGNING_SECRET` for every Worker and signs
   everyone out, and the 2026-10-18 rollout preserved the existing value on purpose (CSPM storage can
   depend on it). Copy the current value to the new Worker only (`wrangler secret put` in
   `services/spyshield-business-api`), and stage the ML-DSA public key and key id with the existing
   ML-DSA staging workflow so they match the other consumers: `JWT_SIGNING_SECRET`,
   `MLDSA_PUBLIC_KEY`, `MLDSA_KEY_ID`, `SECOPS_INGEST_KEY`. `AUTH_TOKEN_PROFILE=ML-DSA-87` is already in
   `wrangler.toml`. Add the Worker to `.github/workflows/set-jwt-secret.yml`, `scripts/` MLDSA staging
   inventories and `docs/security/*` as the ninth auth consumer.
2. Run **Deploy Shield** manually with `deploy_business_api` ticked.
3. Add `spyshield-business-api` to the `deploy-workers.yml` matrix so it deploys before `auth-api`
   issues (the same ordering rule as every other verifier), and make `deploy-shield.yml` redeploy it when
   `services/spyshield-api/src/{business,shared,store,detect,entitlements,outbound,ops}*` changes.
4. Flip routing, in this order, in one change:
   - `frontends/spyshield/wrangler.toml`: add a `SPYSHIELD_BUSINESS_API` service binding.
   - `frontends/spyshield/src/index.js`: add a route for `/spyshield/enrollments` and
     `/spyshield/godseye` **before** the `/spyshield` prefix (routes are first match).
   - `frontends/godseye/wrangler.toml` and `frontends/secops`: point the God's Eye binding at the
     business Worker.
   - The Android app and enrolled devices post to `/spyshield/scans` with an enrollment code; that
     path is served by the frontend, so it needs the same route (`x-spyshield-enrollment` header).
5. Verify, then remove `app.route("/", fleetScan)` and `app.route("/", business)` from
   `services/spyshield-api/src/index.ts`, and the matching cases from its tests.

Known limit: an enterprise-plan user who scans from a signed-in session still uses `POST /spyshield/scans`
on `spyshield-api` (it forwards to SecOps there). Only enrolled devices and the fleet console move.
