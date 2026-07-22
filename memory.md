# memory.md — Basyrix-Decision-Engine

Last updated: 2026-07-12. Persistent context for any assistant or engineer
continuing work on this repository.

## Product identity

Basyrix is a **product suite**, not a consultancy or managed-service bundle. It
is centred on a governed Decision Engine that automates major sources of
operational friction across SecOps, DataOps, GovernanceOps, AI Ops, and FinOps.
It turns events and operational context into explainable decisions,
fail-closed policy evaluations, gated actions, automated workflows, and
auditable outcomes.

Core flow:

```text
event / trigger
      -> context, enrichment, and reasoning
      -> fail-closed policy gate
      -> approved action or orchestrated workflow
      -> audit evidence, rationale, and control status
```

Current product family in this repository:

- **Basyrix Decision Engine** — DSL, reasoning, policy gates, workflows, audit.
- **Basyrix SecOps** — governed security response decisions.
- **Basyrix DataOps** — data-residency and data-governance decisions.
- **Basyrix GovernanceOps** — policy-change approvals and governance controls.
- **Basyrix AI Ops** — independent product engine, currently an empty scaffold.
- **Basyrix FinOps** — FOCUS-normalised multicloud cost governance.
- **Basyrix Threat Intelligence Platform** — analyst intelligence and case
  fusion product.
- **Basyrix Sandbox** — suspicious artefact triage and detonation orchestration.

The `services/` directory name is a technical deployment convention. It does
not mean the product engines are professional services.

## Related repositories

GitHub account: `murtazaraj786`.

- `purview-manager` — standalone Azure Purview provisioning CLI; not part of the
  Decision Engine runtime.
- `SecurityBaselines` — Microsoft security baselines for Intune, MDE, MDO,
  MDCA, and Purview; separate product/repository concern.
- `Torq.io-Hyper-Automation` — explicitly unrelated to Basyrix. Ignore it.
- `IntuneBaseline` — superseded by `SecurityBaselines`, pending deletion if not
  already removed.

## Five independent product engines

The platform is split into five independent Cloudflare Workers. Each owns its
DSL compiler, policy gate, D1 audit database, deployment target, policies, and
workflows. There is no shared runtime or shared audit database.

| Deployment | Product engine | D1 database | Seed content |
|---|---|---|---|
| `services/secops-api/` | SecOps | `basyrix-audit` | `governance.identity.auto_isolate_v2`, `wf-001` |
| `services/dataops-api/` | DataOps | `basyrix-dataops-audit` | `governance.data.residency_enforce_v1`, `wf-002` |
| `services/govops-api/` | GovernanceOps | `basyrix-govops-audit` | `governance.policy_change_approval`, `wf-003` |
| `services/aiops-api/` | AI Ops | `basyrix-aiops-audit` | Empty scaffold |
| `services/finops-api/` | FinOps | `basyrix-finops-audit` | FOCUS profile, ownership policy, `wf-fin-001` |

`src/engine.ts` is deliberately duplicated across all five Workers. There is no
shared engine package. Domain content lives in each engine's `src/data.ts`.
FinOps additionally owns `src/focus.ts` and `src/focus-adapters.ts`.

All Workers have committed `wrangler.toml` files. Source changes must be
redeployed before being described as live production behavior.

## Sixth product engine: Basyrix Council

Added 2026-07-22. `services/council-api/` — multi-model deliberation
(llm-council pattern: independent responses → anonymized peer ranking →
chairman synthesis) combined with a shared workspace (Tutti pattern: shared
context + tasks across participants), governed by a real fail-closed policy
gate. Full design writeup: `llmcouncil.md` at repo root; API reference and
local dev: `services/council-api/README.md`.

- D1 database: `basyrix-council-audit` (created 2026-07-22, uuid
  `3a68fb0a-8cf4-40e0-b385-b6678a636284`).
- **Does not duplicate `engine.ts`** — deliberation (fan out → rank →
  synthesize) isn't the gate/action/loop/condition/audit DSL the other five
  compile and run, so it doesn't force-fit that shape. What's ported (not
  imported — still no shared package) is a scoped-down copy of the fail-closed
  policy evaluator in `src/policy.ts`, because "an unresolved condition
  denies, it never silently passes" applies here too.
- `consensus_score` is **computed** from actual peer-ranking agreement
  (fraction of rankings whose top pick matches the mode), never an LLM's
  self-reported confidence. `governance.council.auto_publish_v1` gates on
  `consensus_score >= 0.7` before a synthesis is authorized as auto-approved;
  below that, the deliberation still runs and audits, it just doesn't trigger
  anything downstream automatically.
- Adds a 4th reasoner provider beyond the other engines' 3 (`workers_ai` /
  `self_hosted` / `azure_foundry`): **`openrouter`**, specifically so one
  council can mix vendors under one API key, matching llm-council's own model
  flexibility. Needs `OPENROUTER_API_KEY` as a secret; untested against a real
  OpenRouter account so far (mock-mode tested only).
- `POST /workspaces/:id/decompose` (Tutti's "goal to tasks") runs a full
  council deliberation to produce the task breakdown, rather than one model's
  guess — the same `runCouncil` primitive `POST /council/deliberate` uses for
  a standalone question.
- TDD throughout: 48 tests (`policy`, `reasoners`, `council`, `workspace`,
  `index` HTTP-layer via `app.request()`), own `test/fake-d1.ts` (two tables:
  append-only `council_sessions`, mutable `workspaces`). All passing locally;
  typecheck clean.
- **Not yet:** deployed and curl-verified live (implemented/tested locally
  only as of 2026-07-22 — confirm the same way every other engine's
  deployment was confirmed before describing this as live); any frontend (no
  canvas, no proxy from `app/`/`appv0/`); Tutti's fuller surface (GUI, app
  ecosystem, real-time push, multi-device tier); wiring a council
  deliberation as a `reason`-equivalent inside another engine's Fabric
  workflow (architecturally straightforward via cross-engine dispatch, not
  built).

## Engine invariants

`compileWorkflow` and runtime evaluation enforce:

- Every action requires a gate in its dependency chain.
- Every execution path terminates in audit evidence.
- Reason nodes always require rationale.
- Action credentials use the fixed `thin_proxy` model.
- Dependency cycles are rejected.
- Policies fail closed when fields or policy references cannot be resolved.
- Missing or stale control evidence produces `gap` or `drift`, never assumed
  compliance.
- Loop bodies may contain reason/action nodes only.
- Loop sources must resolve to arrays and cannot exceed `max_iterations`
  (default 100); failures halt closed.
- Declared workflow stages cannot depend on later stages.

## Loop, condition, and stage DSL

Added 2026-07-12:

- `loop` node type with per-iteration `item` and `index` context.
- `condition` node type: `field`/`operator`/`value` comparison branching to
  `branches.true`/`branches.false`, nestable (a branch may itself contain a
  `condition`). Fails closed to the `false` branch (not a run-halt) when the
  field is unresolved or the comparison is type-incompatible — deliberately
  softer than loop's hard fail-closed halt, since a condition is control flow,
  not an authorization decision.
- One upstream gate authorizes the whole loop batch or all condition branches
  — never re-requested per iteration or per branch.
- Hard fail-closed iteration cap on loops.
- Optional ordered `stages` list with compile-time dependency enforcement.
- Tests cover compilation, execution, and fail-closed behavior for both `loop`
  and `condition` across all five engines (240 engine tests total).
- `spec/02-workflow-dsl.md` includes worked gated-loop and branching-condition
  examples with named n8n and Power Automate adapter targets.

`app/automation.html` authors real `condition` nodes and runs them live (see
Frontends below). Not yet implemented: `loop` or `stages` authoring in either
`app/` or `appv0/`, or `condition` authoring in `appv0/`.

## Basyrix FinOps and FOCUS

Basyrix FinOps uses the **FinOps Open Cost and Usage Specification (FOCUS)** as
its provider-neutral cost boundary. The ingestion profile accepts declared
FOCUS 1.2, 1.3, and 1.4 rows and retains the declared version in every decision
context.

### Shared FOCUS profile

`services/finops-api/src/focus.ts` implements:

- strict required-field validation;
- finite-number validation;
- ISO-8601 charge-period validation;
- provider-neutral account, service, resource, region, cost, and tag context;
- ownership extraction from owner/cost-owner/resource-owner/service-owner/
  application-owner/team tag variants;
- list-to-effective discount amount and rate;
- currency-safe batch summaries that never combine unlike currencies;
- a 1,000-row synchronous request cap.

Generic routes:

```text
GET  /focus
POST /focus/normalize
POST /focus/evaluate
```

### Azure Cost Management adapter

Implemented in `services/finops-api/src/focus-adapters.ts`:

- Adapts supplied Azure Cost Management FOCUS rows.
- Coerces `BilledCost`, `EffectiveCost`, and `ListCost` from numeric strings
  produced by CSV parsing.
- Accepts `Tags` as an object or JSON-encoded object string.
- Preserves provider metadata and defaults to `Microsoft Azure` only on the
  explicit Azure route when provider metadata is absent.
- Uses the same shared validation, policy, and audit path.

Routes:

```text
POST /focus/azure/normalize
POST /focus/azure/evaluate
```

Azure Cost Management can export FOCUS cost-and-usage data to Azure Storage as
CSV or Parquet with partition manifests. **Not yet implemented:** Blob access,
manifest discovery, partition fan-in, CSV/Parquet decoding, scheduled pulls, or
Azure credential storage.

### Google Cloud Billing adapter

Implemented in `services/finops-api/src/focus-adapters.ts`:

- Adapts supplied Google Cloud BigQuery FOCUS query-result rows.
- Coerces BigQuery NUMERIC values represented as strings.
- Converts repeated `x_Tags`, `x_Labels`, and `x_ProjectLabels` key/value records
  into the shared FOCUS `Tags` object.
- Ownership precedence: standard `Tags`, direct `x_Tags`, resource `x_Labels`,
  then `x_ProjectLabels`.
- Accepts `Key`/`Value` and `key`/`value` JSON representations.
- Rejects malformed extension records instead of silently dropping them.
- Preserves provider metadata and defaults to `Google Cloud` only on the
  explicit GCP route.

Routes:

```text
POST /focus/gcp/normalize
POST /focus/gcp/evaluate
```

Google's FOCUS usage-cost export is currently a Preview immutable linked
BigQuery dataset and documents FOCUS 1.2 conformance gaps. **Not yet
implemented:** BigQuery authentication/query execution, linked-dataset
discovery, scheduled ingestion, long-term retention copying, or GCP credential
storage.

### FinOps policy and workflow

Seed policy: `governance.finops.focus_cost_ownership_v1`.

It allows a remediation-ticket action only when:

- `trigger.focus.effective_cost >= 25`; and
- `trigger.focus.owner_present == false`.

The threshold is an initial product default, not a universal FinOps standard.
It must become tenant configurable.

Seed control: `finops.focus.cost_ownership`.

Seed workflow: `wf-fin-001`:

```text
normalised FOCUS row
  -> ownership-priority reasoning with rationale
  -> deterministic policy gate
  -> create ownership-remediation ticket
  -> D1 audit evidence
```

This workflow is intentionally non-destructive. No shutdown, deletion, resize,
or commitment purchase is implemented.

Documentation:

- `services/finops-api/docs/focus-integration.md`
- `services/finops-api/docs/focus-cloud-adapters.md`

Tests:

- `test/focus.test.ts`
- `test/focus-adapters.test.ts`
- `test/data.test.ts`

## Legacy monolith

`services/legacy-monolith-api/` is the original combined Worker
(`basyrix-decision-engine`, script id
`8eb9368ebb7d4de0a78941d6d55d712f`). Its source was reconstructed from the live
bundle and verified line-by-line. It remains deployed and untouched. Retirement
has not been decided. Some `wrangler.toml` values remain inferred; read that
folder's README before redeployment.

## Frontends

### All sites and Workers, at a glance (as of 2026-07-12)

Account's `workers.dev` subdomain is `basyrix` — every Worker is directly
reachable at `https://<script-name>.basyrix.workers.dev/` in addition to
whatever's bound to it via Pages/custom domain. All URLs below curl-verified live.

| Name | Type | URL | Source | Status |
|---|---|---|---|---|
| Decision Engine canvas | Pages | https://basyrix-decision-engine.pages.dev | `app/index.html` | Live, static |
| Hyper-Automation designer | page on above | https://basyrix-decision-engine.pages.dev/automation | `app/automation.html` | Live, wired to real engine |
| Decision Engine v0 | Pages | https://basyrix-decision-engine-v2.pages.dev | `appv0/index.html` | Live, wired to real engine |
| Marketing site | Worker, custom domain | https://basyrix.com (served by Worker script `v1`, https://v1.basyrix.workers.dev) | unknown — not in this repo | Live, authoritative. Decided 2026-07-12: this is production; the duplicate `website/` source and its `basyrix.pages.dev` Pages deployment were retired (source removed from this repo — see below; the live Pages *project* itself still needs manual deletion, no tool available to do it from here). |
| SecOps API | Worker | https://basyrix-secops-api.basyrix.workers.dev (proxied, no direct link, from both Pages apps) | `services/secops-api/` | Live; both Pages apps proxy to this one |
| DataOps API | Worker | https://basyrix-dataops-api.basyrix.workers.dev | `services/dataops-api/` | Live; no frontend proxies to it yet |
| GovernanceOps API | Worker | https://basyrix-govops-api.basyrix.workers.dev | `services/govops-api/` | Live; no frontend proxies to it yet |
| AI Ops API | Worker | https://basyrix-aiops-api.basyrix.workers.dev | `services/aiops-api/` | Live (empty scaffold); no frontend proxies to it |
| FinOps API | Worker | https://basyrix-finops-api.basyrix.workers.dev | `services/finops-api/` | Live; no frontend proxies to it yet |
| Legacy monolith | Worker | https://basyrix-decision-engine.basyrix.workers.dev (script id `8eb9368e…`) | `services/legacy-monolith-api/` | Live; **name-collides** with the Pages project above (open item 16) |
| Basyrix Sandbox | app, not Cloudflare | — (not found via workers.dev/Pages) | `secops/sandbox/` | Deployment status unconfirmed |
| Threat Intelligence Platform | app, not Cloudflare | — (not found via workers.dev/Pages) | `secops/soc-monitor/` | Deployment status unconfirmed |

- `app/` — original static Decision Engine canvas plus `automation.html`, the
  Hyper-Automation (Torq/Logic Apps-style) workflow designer.
- `appv0/` — newer API-wired canvas calling `/runs` and `/compliance`.
- `app/automation.html` authors real `condition` (branching) nodes and its
  "Simulate" button runs the compiled workflow live against the engine — see
  "Live backend wiring" below. Neither app authors `loop` or `stages` yet;
  `appv0/` doesn't author `condition` either.
- `app/` has Playwright smoke tests and pinned `lucide` CDN usage.

### Live backend wiring (fixed 2026-07-12)

Both apps called `fetch("/runs")` etc. against their own Pages origin with
nothing behind those paths — `/runs` 405'd in production, and
`automation.html`'s CSP (`connect-src 'none'`) would have blocked the calls
outright even if a route existed. All 5 engine Workers are deployed, but
nothing routed the Pages domains to them: no custom domain, no Worker route
(`*.pages.dev` has no zone to attach one to), no proxy.

Fixed with a Cloudflare Pages Function service binding — same-origin, no
public URL, no CORS:

- `app/wrangler.toml`, `appv0/wrangler.toml` — unified Pages config binding
  `SECOPS_API` to the deployed `basyrix-secops-api` Worker.
- `app/functions/[[path]].ts`, `appv0/functions/[[path]].ts` — catch-all Pages
  Function routing by an **explicit allowlist** of the Decision Engine's real
  API path prefixes (`/runs`, `/workflows`, `/compliance`, `/policies`,
  `/decisions`, `/audit`, `/health`, `/reasoners`); everything else calls
  `context.next()` for normal static/SPA-fallback handling. Two things had to
  be discovered live before landing here: (1) a `[[path]]` Function runs for
  *every* request, including ones with a matching static file — Pages does
  not silently prefer the asset, so blindly forwarding everything to the
  Worker 404'd `/index.html` and `/automation` (Hono has no such routes); (2)
  `context.next()`'s response status can't be used to detect "no static
  match" either — Cloudflare Pages' default 404 handling serves `index.html`
  with a **200**, SPA-style, for any unmatched path, so a status-code check
  would have silently swallowed `/health` and every other real API call as
  "already served."
- `deploy-cloudflare.yml`'s deploy steps set `workingDirectory: app` /
  `workingDirectory: appv0` and run `pages deploy .` — Wrangler's Pages
  command rejects `--config <custom path>` outright ("Pages does not support
  custom paths for the `wrangler.toml` configuration file"), so the binding
  is only picked up by running from inside the directory that owns it.
- Only binds to `basyrix-secops-api`. Extending to the other four engines
  needs either more bindings + path-prefix routing in the Function, or a
  single gateway Worker in front of all five.
- `automation.html`'s CSP `connect-src` changed from `none` to `self`.

### `POST /runs` inline-workflow bug fixed (2026-07-12)

Found only once real traffic hit the inline-workflow path live: `POST /runs`'s
`{workflow: {...}}` branch called `compileWorkflow(body.workflow)`, but
`compileWorkflow` expects its argument to itself have a `.workflow` property
— so the handler actually required a doubly-nested
`{"workflow": {"workflow": {...fields}}}` body, inconsistent with
`/workflows/compile`'s (correct) single-nested `{"workflow": {...fields}}`
contract. Zero test coverage existed for this HTTP path — `engine.test.ts`
only calls `compileWorkflow`/`executeRun` directly, and `appv0` only ever
uses `workflow_id`, never inline `workflow` — so this shipped unnoticed until
`automation.html`'s live Simulate call hit it. Fixed to
`compileWorkflow({ workflow: body.workflow })` across all 5 services, each
now with a same-origin `test/index.test.ts` exercising the real Hono route
via `app.request()` (not just the underlying engine functions) — 2 tests per
service, 273 tests total across the 5 engines.

### Cloudflare Pages

`.github/workflows/deploy-cloudflare.yml` deploys:

- `app/` to `basyrix-decision-engine.pages.dev`.
- `appv0/` to `basyrix-decision-engine-v2.pages.dev`.

Only Pages are deployed automatically. The five engine Workers and legacy
monolith are not deployed by CI. The current project/source names are confusing
and should be renamed together once product names are agreed.

## SecOps products

### Basyrix Sandbox

`secops/sandbox/` is a Node/Express triage product with:

- file, URL, hash, metadata, and ZIP intake;
- bounded upload/extraction controls;
- pluggable local mock, Lookyloo, CAPE, and Assemblyline engines;
- normalized verdict/evidence output, IOC extraction, queue metrics, and cases;
- optional Basic Auth;
- publishing contract into the Threat Intelligence Platform;
- Azure/CAPE deployment assets and red-network scripts.

Scripts do not prove the Azure/CAPE environment is currently deployed or
production ready.

### Basyrix Threat Intelligence Platform

`secops/soc-monitor/` is a FastAPI plus React analyst workbench with:

- MISP synchronization and known-feed import;
- Torq/Cyble ingestion;
- SQLite/Azure SQL storage;
- sandbox integration;
- SOC Command, Threat Intel, Vulnerability, IOC Feed, Workflow Health, Cases,
  and Sandbox surfaces;
- 2D MapLibre and 3D globe visualizations.

It is a fusion/decision layer, not a replacement for Sentinel, Defender XDR,
Torq, MISP, ServiceNow, Halo, Cyble, or vulnerability platforms. The live TI
Platform-to-Decision-Engine policy/audit bridge remains incomplete.

The Sandbox and TI Platform are not currently covered by the main CI workflow.

## Polyglot starters

`services/node-api`, `services/python-api`, and `services/dotnet-api` are minimal
health-only starters, not the real engine. Their previous CI failures were fixed.

## CI and testing

`.github/workflows/ci.yml` has eight jobs covering the three polyglot starters,
frontend Playwright tests, and an engine matrix — **six** engines as of
2026-07-22 (`council-api` added alongside the original five). Each engine
matrix job runs TypeScript typecheck and Vitest.

New engine behavior is test-first. Tests use plain Vitest and a hand-written
in-memory fake D1 rather than the Workers test pool.

Repository secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` are set.
`.github/workflows/deploy-workers.yml` (added 2026-07-12, `council-api` added
to its matrix 2026-07-22) deploys all 6 engine Workers (matrix job, `npm ci` +
`wrangler deploy` per service) on push to `main`/the dev branch or
`workflow_dispatch` — added specifically to ship a `POST /runs` bugfix (see
"Live backend wiring" above) that lived only in source until a Worker was
actually redeployed. The legacy monolith is still not covered by any deploy CI.

## Open items

1. Rewrite stale root `README.md`, `spec/00-master-architecture.md`,
   `spec/01-fabric-backbone.md`, and `policy/policy-as-code.md` for the current
   independent-engine product architecture.
2. ~~Add Worker deployment CI for the five product engines.~~ Done
   2026-07-12 — see CI section.
3. Add test-first AI Ops product content.
4. Build direct FinOps connectors:
   - Azure Storage manifests and partitions;
   - GCP BigQuery customer-controlled view;
   - AWS FOCUS S3/Athena.
5. Add R2/Queue large-file ingestion, row-level rejection reporting, connector
   freshness/cursors, and reconciliation audit evidence.
6. Make FinOps materiality thresholds and ownership aliases tenant configurable.
7. Add recommendation models for idle resources, rightsizing, budgets, and
   commitment purchases with customer-owned execution adapters.
8. Add FOCUS 1.4 invoice and commitment reconciliation.
9. Decide legacy monolith retirement.
10. Point `policy/security-baseline-requirements.md` at `SecurityBaselines`.
11. Fix stale filename references in `AUDIT.md`.
12. Bring `app/_headers` to full CSP/security-header parity.
13. Add CI and confirm deployment status for the TI Platform and Sandbox.
14. Complete the TI Platform-to-Decision-Engine bridge.
15. Add visual designer support for `loop` and `stages` in `app/` and
    `appv0/`, and for `condition` in `appv0/` — `automation.html` covers
    `condition` only (2026-07-12).
16. Rename the two Pages projects and source directories to clear product
    names. Also resolves a second collision found 2026-07-12: the Worker
    script named `basyrix-decision-engine` (id `8eb9368e…`, the legacy
    monolith) has the exact same name as the `basyrix-decision-engine` Pages
    *project* (deploys `app/`) — they are unrelated, both live, both
    reachable by that name in the Cloudflare dashboard.
17. Validate CI and redeploy FinOps before marketing Azure/GCP adapter behavior
    as production-live.
18. Extend the Pages Function service-binding proxy (currently
    `basyrix-secops-api` only) to the other four engines, or replace it with a
    single gateway Worker, if a workflow needs to originate from DataOps,
    GovOps, AI Ops, or FinOps rather than just being dispatched into from them.
19. Rotate the Cloudflare API token that was pasted into an earlier chat
    transcript this session (value intentionally not repeated here).
20. **Marketing-site duplication — partly resolved 2026-07-12.** User decided
    `v1`/`basyrix.com` is production; `website/` was the duplicate. Its
    source was deleted from this repo (was already out of the Pages deploy
    CI's scope, so this doesn't change what's live). Still open:
    - Manually delete the `basyrix.pages.dev` Pages project in the Cloudflare
      dashboard — no MCP/CLI tool available from this session could do it
      (Cloudflare Developer Platform tools only expose delete for
      D1/KV/R2/Hyperdrive, not Pages projects or Workers).
    - Find where the `v1` Worker's source actually lives (not in this repo)
      and bring it under version control here, or document where it's
      maintained — right now the live production marketing site has no
      known source of truth at all.
21. Delete three fully-superseded git branches — an assistant session
    attempted this 2026-07-12 and got a 403 on `git push --delete` (delete
    isn't in this session's credential scope); needs a human with delete
    rights, via GitHub's UI or `git push origin --delete <branch>`:
    - `claude/basyrix-build-audit-yivp3f` — abandoned early single-Worker
      (`services/worker/`) architecture that predates the 5-engine split;
      merging it would remove the current architecture, not extend it.
    - `feature/focus-azure-gcp`, `feature/focus-finops` — both fully
      squash-merged into `main` already (diffs against `main` are empty or a
      strict subset).
    Keep `main` and `claude/basyrix-platform-dev-bt0kmz` (the designated dev
    branch, kept in lockstep with `main`).
22. Deploy `council-api` and curl-verify it live (`GET /health` at minimum,
    ideally a real `POST /council/deliberate` round trip) — implemented and
    unit-tested locally as of 2026-07-22 but not yet confirmed live, same bar
    every other engine's deployment was held to. Add its live URL to the
    sites/Workers table once confirmed.
23. Wire a real `OPENROUTER_API_KEY` into `council-api` and verify at least
    one live cross-vendor deliberation — the `openrouter` provider path is
    implemented and passes in mock mode only so far.
24. No frontend proxies to `council-api` yet — extend the Pages Function
    allowlist (`app/functions/[[path]].ts`, `appv0/functions/[[path]].ts`) or
    add a dedicated UI, same open question as items already logged for the
    other four unproxied engines (item 18).
