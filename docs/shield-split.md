# Shield split: consumer Worker and business Worker

Basyrix Shield has a consumer TypeScript Worker and business TypeScript Worker, plus a separate Rust endpoint preview Worker. Deployment selection scopes changes to the affected components.

| Worker | Owns | Deploy |
| --- | --- | --- |
| `spyshield-api` | Consumer Shield: diagnostic/indicator checks, public link checker, alerts, personal scan/account deletion, Family safety (legacy GPS routes retained; native sharing capability disabled), threat-intel feeds and daily cron | `Deploy platform` selects reusable `deploy-shield.yml` for its source or shared auth changes |
| `spyshield-business-api` | Shield for Business: fleet enrollment, enrolled-device scan submission, webhooks, SecOps forwarding, legacy aggregate compatibility | The same reusable owner, for business/main Shield source or shared auth changes |

The Rust endpoint preview Worker serves separate authenticated device/agent/security routes, including tenant-scoped corporate location readiness, with no location collection. See [endpoint preview](shield-endpoint-preview.md).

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
4. `deploy-web`: the Shield frontend routes business enrollment and legacy aggregate compatibility
   (`/spyshield/godseye`) to the business Worker. Runs only after selected backend steps did not fail.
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
- Legacy aggregate and SecOps compatibility routes remain mounted; the retired God's Eye product is
  not a current offering. Do not remove compatibility routing without reviewing the current callers and
  tests. The real corporate inventory readiness view is the protected endpoint preview, not a location map.
- Signed-in enterprise users who scan from a session.

The platform workflow now owns releases. A fail-closed business deployment must not advance the frontend when its required backend or credential step fails. Verify actual workflow outcomes and live health after each release; passing local contracts does not prove production connectivity.

