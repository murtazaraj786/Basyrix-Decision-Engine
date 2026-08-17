# SecOps

SecOps is a SOC-focused monitoring, intelligence, and automation platform powered by curated workflow outputs from Torq.

## Architecture Summary

- Torq is the primary SOAR and control plane.
- Fortra, MISP, Microsoft Sentinel, and Microsoft Defender feed into Torq workflows.
- SecOps consumes curated outputs from Torq, not noisy raw telemetry where avoidable.
- Real threat intel comes from abuse.ch's free URLhaus and ThreatFox feeds (see the "Cloud
  Deployment" section below) plus analyst-added custom indicators -- no paid vendor subscription
  (e.g. Cyble) is wired up or required.

## MVP Scope

- Backend API skeleton (FastAPI).
- Frontend dashboard shell (React + TypeScript + Vite).
- Core schemas for Torq dashboard event and workflow results.
- Dashboard endpoints and Torq ingestion endpoints.
- Test fixtures and CI workflow baseline.

## Quick Start

### Backend

1. Create a Python virtual environment.
2. Install dependencies:
   - `pip install -r backend/requirements.txt`
3. Run API:
   - `uvicorn app.main:app --reload --app-dir backend`

Or use the one-click script:

- `powershell -ExecutionPolicy Bypass -File .\scripts\dev-backend.ps1`

### Frontend

1. From `frontend`, install dependencies:
   - `npm install`
2. Run dev server:
   - `npm run dev`

Or use the one-click script:

- `powershell -ExecutionPolicy Bypass -File .\scripts\dev-frontend.ps1`

## VS Code Tasks

Use `Terminal -> Run Task` and select one of:

- `SOC: Frontend Dev`
- `SOC: Backend Dev`
- `SOC: MISP Up`

## Persistence And Database Configuration

SecOps now supports persistent storage for backend entities (dashboard events, workflow results, indicators).

### Storage backends

- `SOC_STORE_BACKEND=memory`: legacy in-memory behavior (data lost on restart)
- `SOC_STORE_BACKEND=sql`: persistent SQL database behavior

### Local persistent default

`scripts/dev-backend.ps1` now defaults to SQL persistence with SQLite:

- `SOC_STORE_BACKEND=sql`
- `SOC_DATABASE_URL=sqlite:///./backend/data/soc_monitor.db`

This means local backend data survives restarts by default.

### Azure SQL (App Service compatible)

For Azure App Service + Azure SQL, configure either:

1. `SOC_DATABASE_URL` as a SQLAlchemy URL (for example using `mssql+pyodbc`), or
2. `AZURE_SQL_CONNECTIONSTRING` as an ODBC-style SQL Server connection string.

If `AZURE_SQL_CONNECTIONSTRING` is set, the backend automatically converts it to SQLAlchemy format and uses `ODBC Driver 18 for SQL Server`.

Recommended Microsoft Entra auth patterns:

- Local dev: `Authentication=ActiveDirectoryDefault;Encrypt=yes;TrustServerCertificate=no;`
- App Service managed identity: `Authentication=ActiveDirectoryMSI;Encrypt=yes;TrustServerCertificate=no;`

Example App Service setting:

`AZURE_SQL_CONNECTIONSTRING=Server=tcp:<server>.database.windows.net,1433;Database=<db>;Authentication=ActiveDirectoryMSI;Encrypt=yes;TrustServerCertificate=no;Connection Timeout=30;`

For user-assigned managed identity, include `User Id=<managed-identity-client-id>` and set `AZURE_CLIENT_ID`.
- `SOC: MISP Down`
- `SOC: MISP Status`

These call the scripts in `scripts/` and are configured in `.vscode/tasks.json`.

## Local MISP For Testing

This repo now includes a local MISP test stack via Docker Compose.

1. Install Docker Desktop and start Docker.
2. Start MISP:
   - `powershell -ExecutionPolicy Bypass -File .\scripts\dev-misp.ps1 -Action up`
3. Check status:
   - `powershell -ExecutionPolicy Bypass -File .\scripts\dev-misp.ps1 -Action status`
4. Open MISP:
   - `http://localhost:8081`
5. Seed curated IOC feed into MISP and sync to SecOps backend:
   - `Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/integrations/misp/seed-curated"`
   - `Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/integrations/misp/sync?limit=300"`
6. Import known external threat feeds into MISP, then sync:
   - `Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/integrations/misp/import-known-feeds?max_per_feed=50"`
   - `Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/integrations/misp/sync?limit=500"`

Automatic operations:

- Backend scheduler can auto-import and sync every 15 minutes by default.
- Configure with `SOC_MISP_SCHEDULER_*` environment variables.
- Indicators older than `SOC_INDICATOR_MAX_AGE_HOURS` are automatically expired from the in-memory store.

Compose file location:

- `infrastructure/docker/misp.compose.yml`

Notes:

- First startup may take a few minutes.
- Default local login for first run is `admin@admin.test` / `admin`.
- Container data persists in the named Docker volumes in the compose file.
- Stop MISP when finished:
  - `powershell -ExecutionPolicy Bypass -File .\scripts\dev-misp.ps1 -Action down`

## Full Project Containerization

You can now run the full stack (frontend + backend + MISP) via Docker Compose.

Compose file location:

- `infrastructure/docker/fullstack.compose.yml`

Run from repo root:

1. Start full stack:
   - `docker compose -f infrastructure/docker/fullstack.compose.yml up -d --build`
2. Check services:
   - `docker compose -f infrastructure/docker/fullstack.compose.yml ps`
3. Stop full stack:
   - `docker compose -f infrastructure/docker/fullstack.compose.yml down`

Default service URLs:

- Frontend: `http://localhost:5173`
- Backend: `http://localhost:8000`
- MISP: `http://localhost:8081`

Notes:

- Backend scheduler is disabled by default in this compose setup to avoid failed import loops before a MISP API key is configured.
- To enable scheduler imports/sync in containers, set `MISP_API_KEY` and `SOC_MISP_SCHEDULER_ENABLED=true` in the backend service environment.

## Cloud Deployment (updated 2026-07-23)

`worker/` is a standalone serverless Cloudflare Worker (Hono + D1, no Docker,
no Containers, Free plan) that ports the real dashboard/workflow-result/
indicator endpoints from this backend — giving `services/secops-api`'s
workflow-result bridge a real, persistent (D1-backed, not in-memory) endpoint
to push to. See `worker/README.md` for the full setup, what's deliberately
not ported (MISP client/scheduler, sandbox integration), and CI wiring.

A [Container](https://developers.cloudflare.com/containers/) deployment of
the full FastAPI backend was tried first but requires the Workers Paid plan;
this account isn't on it, so that approach was replaced with `worker/`
instead of paying for Containers. The FastAPI backend itself (`backend/`)
stays in git for local dev/testing via Docker Compose — it is not what's
deployed to Cloudflare. MISP itself can't reasonably run serverless at all
(see `worker/README.md`) and stays parked — it can come back later as a
Container if that's ever worth paying for.

`frontend/` (the real 7-tab React dashboard — SecOps Command, Threat Intel,
Vulnerability, IOC Feed, Workflow Health, Cases, Sandbox — including the
`globe.gl`-powered 3D threat globe and the MapLibre 2D map) deploys as a
static Cloudflare Pages site, built against `worker/`'s live API
(`VITE_API_BASE_URL` baked in at build time). The Threat Intel / IOC Feed
tabs show real indicators synced every 6 hours from abuse.ch's URLhaus and
ThreatFox feeds (see `worker/src/feeds.ts`), plus any indicators an analyst
adds manually via the "Add Custom Indicator" form (backed by
`POST /indicators/custom`) — replacing the original design's Cyble/MISP-only
narrative, neither of which was ever actually wired up.

The same sync also pulls the full Basyrix SecOps feed catalogue when the intel
bridge is configured (`worker/src/intel-bridge.ts`): set `SECOPS_INTEL_API_URL`
and the matching `SECOPS_INTEL_API_KEY` secret and every feed in
`services/secops-intel-api` reaches the Indicators tab, hashes included. It
asks each feed for its own slice rather than taking a flat "most recent N" —
one sync stamps every indicator it writes with the same timestamp, so a flat
pull returns whichever feed wins the tie-break and nothing else. Leave the
secret unset and the portal keeps to the two feeds it fetches itself. The
`/integrations/sandbox/*` stub returns an honest "not configured" response
so that tab shows a clean disabled state instead of a stale or broken one.

Live at **`https://soc-monitor-asf-1r2.pages.dev`**. The Cloudflare *project*
is named `soc-monitor-asf` (not `soc-monitor` -- that plain name was already
globally taken by an unrelated site, so Cloudflare auto-suffixed it), but the
project's public `*.pages.dev` subdomain is a further-suffixed
`soc-monitor-asf-1r2` -- confirmed by curling both domains directly:
`soc-monitor-asf.pages.dev` (no `-1r2`) serves stale content from an early
deploy and does not update on new pushes; `soc-monitor-asf-1r2.pages.dev` is
the one that actually tracks every deploy. The CI job
(`deploy-soc-monitor-frontend` in `deploy-cloudflare.yml`) targets the
project name `soc-monitor-asf` explicitly (that's what `--project-name`
takes, not the subdomain) — don't "fix" it back to `soc-monitor`, that would
silently spawn a new, different project instead of updating this one. When
sharing or linking the dashboard, use `soc-monitor-asf-1r2.pages.dev`.

## Initial Endpoints

- `GET /health`
- `GET /version`
- `GET /dashboard/summary`
- `POST /ingest/torq/dashboard-event`

## Current Screenshots

### Frontend Dashboard (Current)

![SecOps frontend dashboard](docs/screenshots/frontend-dashboard-current.png)

### Backend API Docs (Current)

![SecOps backend Swagger UI](docs/screenshots/backend-swagger-current.png)

## Security Notes

- Torq ingest currently supports API key placeholder validation.
- Use `.env.example` for local configuration defaults.
- Do not commit real secrets.
