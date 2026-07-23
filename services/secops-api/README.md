# secops-api

SecOps's independent slice of the Decision Engine: DSL compilation, four
fail-closed policy gates, and a D1-backed audit trail. No shared runtime with
the other four engines — `src/engine.ts` here is a deliberate duplicate of the
same file in `dataops-api/`, `govops-api/`, `aiops-api/`, and `finops-api/`.
This is the current build priority alongside `app/automation.html`
(Hyper-Automation) — see the root README's Status section.

## D1 database

Uses `basyrix-secops` (its own dedicated database, created 2026-07-22). Until
then this pointed at `basyrix-audit` — the same database
`services/legacy-monolith-api/` still uses — an accidental holdover from
before the per-engine naming convention existed, not an intentional shared
audit trail. Both were empty (0 tables) at the time of the split, so no data
was at risk in decoupling them.

## Recovery note

This service's logic did not exist in any of the four Basyrix repos before
this commit. It was reconstructed from the deployed bundle of the live,
unversioned `basyrix-decision-engine` Worker — see `services/README.md` for
the full recovery context. Every code path, string, and error message was
preserved from the original; only esbuild's scope-collision variable renames
were cleaned up and type annotations were added back (the compiled bundle
strips all of them).

Before the first deploy from this source, diff `wrangler.toml` against
whatever the live Worker's dashboard configuration actually is — the
`nodejs_compat` flag is inferred from the bundle's polyfills, not confirmed.

## Seeded content

4 policies, 4 workflows (added 2026-07-23):

- `wf-001` suspicious OIDC token reuse → triage → gate
  (`governance.identity.auto_isolate_v2`) → revoke token + notify SOC → audit
- `wf-002` brute-force / credential-stuffing burst → triage → gate
  (`governance.identity.account_lockout_v1`) → lock account + notify → audit
- `wf-003` phishing email delivered → triage → gate
  (`governance.email.quarantine_v1`) → quarantine message + notify → audit
- `wf-004` ransomware behavior detected → triage → gate
  (`governance.endpoint.isolate_v1`) → isolate device + notify → audit

Controls: `dora.ict.art9`, `fca.sysc.13.7` — both mapped to all four policies,
demonstrating one pair of gate checks servicing two regulatory frameworks
across four different response types.

`test/data.test.ts` asserts every seeded workflow actually compiles, every
gate's `policy_ref` resolves, every policy has a reasoner config, and each
policy's allow conditions are satisfiable by its own workflow's triage output.

## SOC Monitor bridge

After every `POST /runs`, `src/soc-monitor-bridge.ts` flattens the `RunResult`
into the `WorkflowResult` shape `secops/soc-monitor/backend/app/models/schemas.py`
already defines, and pushes it to `SOC_MONITOR_INGEST_URL` +
`/ingest/torq/workflow-result` (fire-and-forget via `waitUntil`, never fails or
slows down the run). No-op if `SOC_MONITOR_INGEST_URL` isn't set — which is the
current default, since soc-monitor's own deployment isn't live yet. This is
results-out telemetry only; see `memory.md`'s 2026-07-23 entry for what's still
open (tenant ID, correlation ID, indicators feeding back in as trigger context).

## API

Same shape as every other engine service: `GET /health`,
`POST /workflows/compile`, `GET/POST /workflows`, `GET /policies`,
`GET /reasoners`, `POST /decisions`, `POST /runs`, `GET /audit`,
`GET /compliance`. See `services/README.md` for the full route table.

## Local development

```bash
cd services/secops-api
npm install
npm run dev
npm run typecheck
```

## Deploy

```bash
npm run deploy
```

Wired into CI: `.github/workflows/deploy-workers.yml` deploys this (and the
other six Worker services) on every push touching `services/*-api/**`.
