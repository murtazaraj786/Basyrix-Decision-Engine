# Shield split: consumer Worker and business Worker

Basyrix Shield now has two backends so a change to one ships without the other.

| Worker | Owns | Deploy |
| --- | --- | --- |
| `spyshield-api` | Consumer Shield: scanner, malware (AV) checks, public link checker, alerts, account data deletion, Family Shield and location (GPS), threat-intel feeds and the daily cron | `Deploy platform` selects reusable `deploy-shield.yml` for its source or shared auth changes |
| `spyshield-business-api` | Shield for Business: fleet enrollment, enrolled-device scan submission, webhooks, SecOps forwarding, God's Eye | The same reusable owner, for business/main Shield source or shared auth changes |

## How the code is shared

The business routes live in `services/spyshield-api/src/business.ts`; pieces both Workers need
(plan scoping, response shaping, account auth) are in `src/shared.ts`. `spyshield-business-api`
imports that source, so a scan is scoped, shown and authorised identically by both. Both Workers read
and write the same `spyshield` D1 database, so there is no data migration. The business Worker has
no cron: feed refresh and retro-hunt stay with `spyshield-api`.

## How it deploys now

Merging affected changes to `main` runs `Deploy platform`, which calls reusable
`deploy-shield.yml` in this order:

1. `deploy-api`: `spyshield-api`, when its code changed.
2. `deploy-business`: deploys `spyshield-business-api` and provisions its secrets, idempotently and without
   printing them:
   - `MLDSA_PUBLIC_KEY` and `MLDSA_KEY_ID`: the public values recorded in
     `docs/security/production-mldsa-deployment.json`, the same ones the other consumers hold. The private
     key is never given to this Worker.
   - `JWT_SIGNING_SECRET`: created once, only if missing. Under the ML-DSA-87 profile it salts rate-limit
     keys and does not verify sessions, so it need not match the other Workers (and `set-jwt-secret.yml`
     must not be used: it rotates every Worker's value and signs everyone out).
   - `SECOPS_INGEST_KEY`: secrets cannot be read back from Cloudflare, so it is not copied. When a holder
     is missing it (as on this Worker's first deploy), the job mints a new key and moves all four holders
     (`secops-portal`, `secops-api`, `spyshield-api`, this Worker) to it in an order that never rejects a
     sender. See `docs/secops-ingest-key.md`. If the portal never accepts the new key, nothing else
     changes, the job fails and the frontend is not routed.
3. `deploy-endpoint`: the Rust endpoint backend, only for its backend/build changes.
4. `deploy-web`: the Shield frontend, which now sends `/spyshield/enrollments` and `/spyshield/godseye`
   to the business Worker. Runs only after selected backend steps did not fail.
   UI-only changes skip backend rebuilds and secret provisioning.

`deploy-workers.yml` is now the single platform orchestrator. It waits for Shield and
all selected verifier owners before `auth-api` issues. The Shield Workers have no
second deployment matrix. See `docs/ci-and-deployments.md`.

## Owner steps

None. Every secret this Worker needs is created by the workflow. The ingest-key step also writes secrets on
`secops-portal` and `secops-api`, so this deploy is not Shield-only when it rotates.

## Still on the consumer Worker (deliberately)

- Enrolled-device scans (`POST /spyshield/scans` with `x-spyshield-enrollment`): the frontend routes by
  path prefix, and this shares a path with consumer scans.
- God's Eye (`frontends/godseye`) and SecOps (`frontends/secops`) still call `spyshield-api` for
  `/spyshield/godseye` and enrollments, so `spyshield-api` keeps mounting the business routes. Moving those two
  frontends is a follow-up (godseye redeploys a Container); once done, delete
  `app.route("/", business)` and `app.route("/", fleetScan)` as appropriate from `spyshield-api/src/index.ts`.
- Signed-in enterprise users who scan from a session.

Not exercised: the secrets step and the routing have only been checked with actionlint and a local routing
test; the first merge is the first real run. Because `deploy-business` is fail-closed, a bad first run
leaves the frontend unrouted rather than broken.

