# secops/soc-monitor/container

Deploys `secops/soc-monitor/backend`'s FastAPI app as a [Cloudflare Container](https://developers.cloudflare.com/containers/) — a single always-on-demand instance (`getContainer(env.SOC_MONITOR, "singleton")`), not a per-tenant workload. This exists specifically so `services/secops-api`'s `soc-monitor-bridge.ts` has a real, reachable endpoint to push `WorkflowResult`s to; it does not include the frontend dashboard, MISP, or the sandbox stack.

## What's deployed vs. what isn't

- **Deployed:** `backend/app/main.py` (FastAPI) via `backend/Dockerfile`, built with `image_build_context = ".."` so the existing `COPY backend/...` paths resolve unchanged.
- **Not deployed here:** the Vite/React frontend (`../frontend/`), MISP (`../infrastructure/docker/misp.compose.yml` — MariaDB + Redis + misp-core/modules), and the sandbox stack (`secops/sandbox/`, explicitly out of scope per the decision to keep sandbox as a future placeholder).
- The MISP sync scheduler is explicitly disabled (`SOC_MISP_SCHEDULER_ENABLED=false` in `src/index.ts`'s `envVars`) since there's no MISP instance for it to reach from here.

## Storage: in-memory, not durable

No `SOC_STORE_BACKEND` or `DATABASE_URL` is set, so the backend defaults to its in-memory store (`backend/app/services/store.py`'s `create_store_from_env`). **Data resets whenever this container instance restarts, redeploys, or is evicted after `sleepAfter` idle time.** That's an acceptable tradeoff for a telemetry sink that secops-api pushes results into — it is not yet a system of record. Before this needs to retain anything durably, swap in `SqlStore` against a real backend (D1 via Hyperdrive, or Azure SQL per the existing README) rather than trying to persist the container's local filesystem, which containers don't guarantee across restarts either.

## Requirements

- **Workers Paid plan** — Containers billing is not available on the Free plan. If `wrangler deploy` fails with a billing/plan error, that's why.
- Docker (or a Docker-compatible daemon) available wherever `wrangler deploy` runs, to build and push the image. `ubuntu-latest` GitHub Actions runners have this preinstalled; a local dev sandbox without a Docker daemon cannot deploy this (confirmed during initial setup — `docker info` failed in the assistant's own sandbox, so this must be deployed via CI, not a local `wrangler deploy`).
- **Node.js ≥22** — the `wrangler@^4.20.0` this package pins (needed for Containers support) requires it. This is newer than the Node 20 the other `services/*-api` jobs in `deploy-workers.yml` use; the `deploy-soc-monitor` job sets `node-version: '22'` specifically for this reason. Running `npx wrangler` under Node 20 makes `wrangler-action`/npm fall back to installing wrangler 3.x instead, which conflicts with this package's `@cloudflare/workers-types@^5` and fails outright — confirmed the hard way on the first CI run.

## Secrets

Set once after the first deploy, and keep it in sync with `services/secops-api`'s own secret of the same value:

```bash
npx wrangler secret put TORQ_INGEST_API_KEY
# must be the exact same value as services/secops-api's SOC_MONITOR_INGEST_API_KEY
```

Then point `services/secops-api` at this deployment (its own `wrangler.toml`):

```bash
cd services/secops-api
npx wrangler deploy --var SOC_MONITOR_INGEST_URL:https://<this-worker's-workers.dev-or-custom-domain>
npx wrangler secret put SOC_MONITOR_INGEST_API_KEY   # same value as above
```

## Local development

```bash
cd secops/soc-monitor/container
npm install
npm run dev   # requires a local Docker daemon
```

## Deploy

```bash
npm run deploy
```

Wired into CI: `.github/workflows/deploy-workers.yml`'s `deploy-soc-monitor` job runs this on every push touching `secops/soc-monitor/container/**` or `secops/soc-monitor/backend/**`.
