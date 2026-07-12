# memory.md — Basyrix-Decision-Engine

Last updated: 2026-07-11. Written as persistent context for any assistant (Claude,
Copilot, ChatGPT, etc.) picking up work on this repo without prior conversation
history.

## What this repo is

The core of the **Basyrix product platform**: a governance and decision engine
that automates major sources of operational friction and streamlines governed
execution across SecOps, DataOps, GovernanceOps, AI Ops, and FinOps. It turns
events and operational context into explainable decisions, fail-closed policy
evaluations, gated actions, automated workflows, and auditable outcomes.

Basyrix must be framed as a **product suite**, not as a consultancy, managed
service, or loose collection of technical services. The Decision Engine,
domain engines, workflow designer, Threat Intelligence Platform, and Sandbox
are products or product modules. Professional services may eventually support
onboarding and integration, but they are not the core identity or primary value
proposition.

The repo is built around a DSL compiler, fail-closed Policy-as-Code evaluation,
gated workflow execution, and D1-backed audit trails with compliance drift
detection. It also contains SecOps products under `secops/`: a Threat
Intelligence Platform/SOC analyst workbench and a malware/URL triage Sandbox.
Those products are not additional governance engines and must not be confused
with the five independent Cloudflare Worker product engines described below.

**Sibling repos in the same platform** (separate GitHub repos, same account
`murtazaraj786`):
- `purview-manager` — unrelated-in-content Python CLI for provisioning Microsoft
  Purview accounts via Azure SDKs. Not part of the Decision Engine's runtime.
- `SecurityBaselines` (in progress, see below) — Microsoft security configuration
  baselines (Intune/MDE/MDO/MDCA/Purview), a separate concern from this repo's
  governance-engine code.
- `Torq.io-Hyper-Automation` — **explicitly unrelated to Basyrix**, per direct
  instruction from the project owner. Do not treat it as part of this platform.

## Product model and positioning

The platform automates operational decision paths that would otherwise require
manual triage, repeated portal switching, cross-team handoffs, approval chasing,
policy interpretation, evidence collection, and audit reconstruction.

Core product flow:

```
event / trigger
      ↓
context, enrichment, and reasoning
      ↓
fail-closed policy gate
      ↓
approved action or orchestrated workflow
      ↓
audit evidence, decision rationale, and control status
```

Current product family inside this repo:

- **Basyrix Decision Engine** — the governed automation foundation, DSL, policy
  gate, workflow execution, reasoning, and audit model.
- **Basyrix SecOps** — security decisions and governed response automation.
- **Basyrix DataOps** — data residency and data-governance decisions.
- **Basyrix GovernanceOps** — policy-change governance and approval controls.
- **Basyrix AI Ops** — AI operational governance product engine; currently an
  empty scaffold awaiting product content.
- **Basyrix FinOps** — FOCUS-normalised cloud and technology cost governance,
  beginning with accountable ownership of material spend.
- **Basyrix Threat Intelligence Platform** — analyst-facing intelligence,
  correlation, IOC, case, vulnerability, and workflow fusion product.
- **Basyrix Sandbox** — suspicious-file, URL, hash, and artefact triage,
  detonation-orchestration, evidence, and verdict product.

The `services/` directory name is a technical repository convention for
independently deployed Workers and starter APIs. It does **not** mean these
should be commercially positioned as professional or managed services.

## Architecture: 5 fully independent product engines

The platform is split into 5 independent Cloudflare Workers, each with its own
DSL compiler, policy gate, D1 audit trail, and deploy target — **no shared
runtime or shared audit database between them**. This was a deliberate
architecture decision (overriding earlier spec docs that described "one shared
engine" — those docs are now stale, see Open Items below).

| Deployment path | Product engine | D1 database | Content |
|---|---|---|---|
| `services/secops-api/` | SecOps | `basyrix-audit` (pre-existing prod DB) | `governance.identity.auto_isolate_v2` policy, `wf-001` (OIDC token reuse → isolate + notify) |
| `services/dataops-api/` | DataOps | `basyrix-dataops-audit` | `governance.data.residency_enforce_v1`, `wf-002` (residency violation → quarantine) |
| `services/govops-api/` | GovernanceOps | `basyrix-govops-audit` | `governance.policy_change_approval` (meta-gate policy), `wf-003` (policy change → review + apply) |
| `services/aiops-api/` | AI Ops | `basyrix-aiops-audit` | **Empty scaffold** — no policies/workflows yet |
| `services/finops-api/` | FinOps | `basyrix-finops-audit` | FOCUS 1.2–1.4 normalisation; `governance.finops.focus_cost_ownership_v1`; `wf-fin-001` (material unowned cost → governed remediation ticket) |

Each Worker deployment's `src/engine.ts` (DSL compiler, fail-closed policy
evaluator, topological workflow executor, D1 audit read/write, multi-provider
LLM reasoning) is a **verbatim duplicate** across all five — deliberate, not
drift. `src/data.ts` is the file that differs by product engine (policies,
controls, workflows, reasoner configs). FinOps additionally owns `src/focus.ts`
for its provider-neutral ingestion boundary. All 5 Workers have committed
`wrangler.toml` files and were previously deployed live; changes must still be
redeployed before claiming the new FinOps content is live.

### Core invariants enforced by `compileWorkflow` (not left to workflow authors)
- Every `action` node needs a `requires_gate` pointing at a `gate` node in its
  dependency chain.
- Every path terminates in an `audit` node.
- `rationale_required` on `reason` nodes is fixed `true` — no silent LLM decisions.
- `credential_mode` on action connectors is fixed to `thin_proxy`.
- No dependency cycles.
- `loop` bodies must be type `reason` or `action` only; body node ids must
  exist and are exempt from the audit-terminal rule (they're internal to their
  owning loop, not independent paths).
- If `workflow.stages` is declared, a node cannot `depends_on` a node in a
  later-declared stage — enforced at compile time, not a convention.

`evaluatePolicy` and `controlStatus` are **fail-closed**: unresolved
conditions, missing `policy_ref`, or stale audit evidence all deny/drift, never
silently pass. `loop` follows the same posture: an `over` field that doesn't
resolve to an array, or a resolved array longer than `max_iterations`
(default 100), fails the run closed rather than skipping or truncating
silently.

### Fabric DSL: `loop` and `stages` (added 2026-07-12)

Extends the DSL (`spec/02-workflow-dsl.md`) with two constructs needed for
"proper loops/steps/multistage" parity with Torq/Power Automate/n8n-style
builders:

- **`loop` node type** — iterates a `reason`/`action` body once per item in
  an array resolved from run context (e.g. a triage node's
  `affected_hosts` list). Gated **once, upstream** of the loop, not per
  iteration — one policy decision authorizes the whole batch; this is a
  deliberate choice preserving "one gate, one authorization" rather than
  letting per-item gate re-evaluation blur into an un-audit-able mix of
  allow/deny outcomes within a single run. Each iteration's context gets
  `item` and `index`. `max_iterations` (default 100) is a hard fail-closed
  cap, not a soft warning.
- **`stages`** — optional top-level ordered list; nodes opt in via
  `stage: <id>`. When declared, enforced at compile time: a node cannot
  depend on a node in a later stage. Workflows that don't declare `stages`
  are unaffected (backward compatible).
- Implemented in `engine.ts` (verbatim-duplicated across all 5 services, per
  convention) with TDD: 14 new tests in `test/engine.test.ts` (compile-time
  validation + `executeRun` iteration/fail-closed behavior), written failing
  first. All 5 services: 35/35 tests green, clean typecheck.
- `spec/02-workflow-dsl.md` gained a full worked example (`wf-003`) showing
  a gated loop fanning out over N hosts plus two parallel adapter
  connectors — `n8n.security_revoke_batch_workflow` and
  `power_automate.security_incident_flow` — formalizing n8n and Power
  Automate as the two named v0 connector adapter targets from
  `spec/01-fabric-backbone.md`'s Action/Connector Layer.
- **Not yet done**: no visual designer support for authoring loops/stages
  (`app/` and `appv0/` are flat-node canvases today, no loop/stage node
  type in their UI); no live engine redeploy has happened since this
  change (see CI/deploy section — `CLOUDFLARE_API_TOKEN`/`ACCOUNT_ID` are
  set for the *Pages* deploy workflow, not yet wired to a Workers deploy
  for the 5 engine services).

## FinOps product: FOCUS cost governance

Basyrix FinOps now uses **FOCUS (FinOps Open Cost and Usage Specification)** as
its provider-neutral cost-and-usage boundary. FOCUS 1.4 is the latest public
specification, ratified on 2026-06-04. AWS currently exports FOCUS 1.2, so
Basyrix accepts declared versions 1.2, 1.3, and 1.4 and retains the source
version in every normalised decision context.

### Implemented

- `services/finops-api/src/focus.ts`
  - Basyrix Cost and Usage ingestion profile.
  - Required-field, finite-number, timestamp, period-order, tag-shape, and
    supported-version validation.
  - Provider-neutral normalisation of account, service, resource, location,
    charge, cost, and tag fields.
  - Ownership extraction from normalised tag aliases.
  - List-to-effective discount amount/rate derivation where `ListCost` exists.
  - Batch summaries grouped by currency; unlike currencies are never combined.
  - 1,000-row HTTP request limit.
- API routes:
  - `GET /focus` — support/profile discovery.
  - `POST /focus/normalize` — batch validation and normalisation.
  - `POST /focus/evaluate` — single-row normalisation, fail-closed policy
    evaluation, and D1 audit write.
- Seed policy: `governance.finops.focus_cost_ownership_v1`.
  - Allows the ownership-remediation action only when
    `trigger.focus.effective_cost >= 25` and `owner_present == false`.
  - The £/$/currency-unit 25 threshold is an initial product default, not a
    universal FinOps mandate; it must become tenant-configurable.
- Seed control: `finops.focus.cost_ownership`.
- Seed workflow: `wf-fin-001`, a non-destructive path:

```
normalised FOCUS cost row
  → rationale-bearing ownership assessment
  → deterministic policy gate
  → create ownership-remediation ticket
  → audit
```

- Tests were written first in `test/focus.test.ts` and `test/data.test.ts`.
- Detailed design and API documentation:
  `services/finops-api/docs/focus-integration.md`.

### Boundaries and not-yet-built items

- This is a **Basyrix ingestion profile**, not a full FOCUS conformance
  validator. Use the official validator/provider conformance reports at the
  data-generator boundary.
- There is not yet an AWS S3/Athena connector, Azure adapter, GCP adapter, R2
  large-file path, recommendation ingestion model, or tenant configuration UI.
- No shutdown, deletion, resize, or commitment-purchase action is implemented.
  Destructive or financially binding actions require explicit approval,
  customer-owned credentials, rollback design, and audit evidence.
- The new FinOps content is source-controlled but must be tested in CI and
  deployed before being presented as live production functionality.

## The legacy monolith

`services/legacy-monolith-api/` — the **original** combined Worker
(`basyrix-decision-engine`, script id `8eb9368ebb7d4de0a78941d6d55d712f`) that
predates the 5-engine split. It was live in production with real D1/Workers AI
bindings but had **zero source control** for most of this project's history.
Its source was reconstructed by reading the deployed bundle and verified
line-by-line against a fresh pull of the live bundle with no discrepancies. It
is **still running in production, untouched**, separate from the 5 new engines.
No decision has been made on retiring it. Several `wrangler.toml` fields
(compatibility_date, exact configured vars) remain unconfirmed inferences — see
that directory's README before redeploying from this source.

## Frontend (`app/`, `appv0/`)

- `app/index.html` — Decision Engine canvas (workflow editor UI, in-memory only, no backend)
- `app/automation.html` — Hyper-Automation workflow designer (Power Automate/Torq-style
  visual builder: triggers, conditions with true/false branching, DSL output,
  run). **Now wired to the live Decision Engine** (2026-07-12) — see below.
- `appv0/index.html` — newer canvas app, wired to the **live Cloudflare Worker
  API** (`POST /runs`, `GET /compliance`). Added by a separate session; not yet
  feature-matched with `app/` (e.g. no `automation.html` equivalent, no
  condition/loop authoring).
- **Neither the loop nor the `condition` DSL node has visual designer support in
  `appv0/`** — still a flat-node canvas. `app/automation.html` is the one app
  that authors real branching (`condition`); neither app authors `loop` yet.
- Both `app/` have Playwright smoke tests (`app/test/`, `app/playwright.config.ts`):
  console/network error checks, DOM presence, nav, tab switching, and Simulate.
- CDN calls are stubbed via `page.route()` for deterministic tests.
- `lucide` CDN script was pinned to `1.24.0` (was unpinned `@latest`).

### `automation.html` is now a real Fabric DSL authoring tool (2026-07-12)

Previously the canvas compiled to an ad-hoc, unused YAML-ish format and
"Simulate" was a client-side `setTimeout`/`Math.random()` fake with no backend
call at all — it looked functional but never touched the engine. As of
2026-07-12 it compiles to and runs against the **real** Fabric DSL:

- `compileToFabric(wf)` in `app/automation.html` maps every step type to a real
  Fabric node: `ai_analyze`→`reason`, `gate`→`gate`, `condition`→`condition`
  (new node type, see below), `http`/`engine_call`/`notify`/`transform`/
  `set_variable`/`delay`→`action` with a type-appropriate `connector.target`.
  Gates stay "active" for every step downstream until a later Gate Check step
  replaces them, including inside condition branches — same posture the engine
  itself enforces for loop bodies. An `audit` node is synthesized automatically
  (the UI has no explicit audit step — matches the "gate is enforced, not
  optional" philosophy already baked into the DSL).
- The Condition step's config changed from a freeform `expression` string to
  structured `field`/`operator`/`value` — a direct, unambiguous mapping to the
  engine's real `condition` node instead of a string that would need parsing.
- `ai_analyze` steps gained a `decision_options` field (pipe-separated) so the
  compiled `reason` node's `output_schema.decision` is real and controllable —
  needed so a downstream `condition` can actually branch on the reasoner's
  output in both mock and live-LLM modes.
- The "Simulate" button (label kept for continuity) now: compiles via
  `compileToFabric`, dry-validates via `POST /workflows/compile`, then executes
  via `POST /runs`, and renders the *actual* run trace (gate allow/deny with
  real policy reasons, reason rationale, which branch a condition took and
  whether it was `fail_closed`, action `executed`/`not_authorized`/
  `skipped_branch`, the audit id) — not a fake log.
- A "Trigger payload (JSON)" textarea was added to the Run Log tab, feeding
  `trigger_event` on `/runs`.
- CSP on `/automation.html` and `/automation` was `connect-src 'none'`
  (self-contained, no fetches at all) — changed to `connect-src 'self'` so the
  same-origin calls above are actually allowed by the browser.
- Verified end-to-end: extracted the compiled `loadExample()` document via a
  headless Chromium run and fed it directly through the real
  `compileWorkflow`/`executeRun` in `services/secops-api/src/engine.ts` — both
  branches (critical → isolate+page, non-critical → notify-only) compile and
  execute correctly, including the audit write.

### `condition` node type added to the Fabric DSL (2026-07-12)

TDD'd the same way `loop` was: true/false branching with nesting, added to
`engine.ts` and `engine.test.ts` verbatim across all 5 engine services (240
tests total, all green). Design, matching the "Loops" section's rationale
style — full writeup in `spec/02-workflow-dsl.md` under "Conditions":

- `field`/`operator`/`value` (operator reuses `PolicyCondition`'s
  `equals|in|gte|lte|contains`) evaluated against run context; `branches:
  {true: [ids], false: [ids]}`.
- **Fails closed to the `false` branch, not the whole run** — deliberately
  different from `loop`'s hard-halt fail-closed posture. A condition is
  control flow, not an authorization decision; unresolved/type-incompatible
  comparisons take the safe "don't act" branch and continue, flagged
  `fail_closed: true`, rather than killing the run.
- Branches inherit the gate active before the condition (same "gated once
  upstream" rule as loop bodies) — no per-branch re-authorization.
- Branch nodes may be `reason`, `action`, or **another `condition`** — nesting
  is native (the exact "if IPv4 → is it in the block list?" shape from a
  Torq-style canvas), not a workaround.
- The branch not taken is recorded as `skipped_branch` in the run trace,
  recursively for anything nested inside it — nothing in a skipped branch
  touches context or dispatches a connector.
- Branch body nodes are exempted from the "terminal node must be audit" check,
  same mechanism as loop body nodes (`bodyIds` in `engine.ts` now merges
  `loopBodyIds` and `conditionBodyIds`).

### Live backend connectivity: Pages Functions service-binding proxy (2026-07-12)

Both Pages sites called `fetch("/runs")` etc. against their own static-file
origin with **nothing behind those paths** — `/runs` 405'd in production;
`appv0`'s "wired to the live API" claim and `automation.html`'s CSP
(`connect-src 'none'`, which would have blocked it anyway) were both
aspirational, not actually connected. Root cause: all 5 engine Workers (and
the legacy monolith) *are* deployed (`basyrix-secops-api`, `-dataops-api`,
`-govops-api`, `-aiops-api`, `-finops-api` — confirmed live via the Cloudflare
account), but nothing routed the Pages domains to them — no custom domain, no
Worker route (routes need a zone; `*.pages.dev` has none), no proxy.

Fixed with Cloudflare's native Pages↔Workers integration — a Pages Function
service binding, no public URL, no CORS, same-origin from the browser:

- `app/wrangler.toml`, `appv0/wrangler.toml` — unified Pages config
  (`pages_build_output_dir = "."`) with `[[services]] binding = "SECOPS_API",
  service = "basyrix-secops-api"`.
- `app/functions/[[path]].ts`, `appv0/functions/[[path]].ts` — catch-all Pages
  Function forwarding any request with no matching static file straight to the
  bound Worker (`context.env.SECOPS_API.fetch(context.request)`). Cloudflare
  Pages serves static assets first, so this only fires for the API surface
  (`/runs`, `/workflows`, `/workflows/compile`, `/compliance`, `/policies`,
  `/decisions`, `/audit`, `/health`, `/reasoners`) — `/index.html`,
  `/automation.html`/`/automation` are unaffected.
- `.github/workflows/deploy-cloudflare.yml` — both `wrangler pages deploy`
  commands now pass `--config app/wrangler.toml` /
  `--config appv0/wrangler.toml` so the service binding is picked up.
- This only proxies to `basyrix-secops-api`, not the other 4 engines — correct
  for now since both frontends only ever call secops-api endpoints. Extending
  to DataOps/GovOps/AI Ops/FinOps would mean either more bindings + routing by
  path prefix in the Function, or (cleaner long-term) a single gateway Worker
  in front of all 5 that the Pages Functions bind to instead.

### Live Cloudflare Pages deployment (added 2026-07-12)

`.github/workflows/deploy-cloudflare.yml` deploys on push to `main`/the dev
branch (paths: `app/**`, `appv0/**`) and via manual `workflow_dispatch`:

- `app/` → Pages project `basyrix-decision-engine` →
  `https://basyrix-decision-engine.pages.dev`
- `appv0/` → Pages project `basyrix-decision-engine-v2` →
  `https://basyrix-decision-engine-v2.pages.dev`

Notes for whoever touches this next:
- `wrangler pages project create` (v3.90.0, via `cloudflare/wrangler-action@v3`)
  has a bug where it drops the account ID from its API request
  (`/accounts//pages/projects`, empty segment) even though the immediately
  following `pages deploy` step resolves the same `accountId` input
  correctly. Worked around by creating the project via a direct
  `curl -X POST .../accounts/<id>/pages/projects` call instead of the
  wrangler subcommand — see the `Ensure Pages project exists` step.
- The project was originally going to be named `appv2`, but that name was
  **already taken globally** on `*.pages.dev` by an unrelated company —
  Cloudflare silently accepted the create call and suffixed the actual
  project to `appv2-cyp` with no error, which is why the project is now
  named `basyrix-decision-engine-v2` instead. If a future deploy ever lands
  on an unexpected suffixed domain again, check for a global name collision
  first, not a config bug.
- `website/` (the marketing site → Pages project `basyrix`) was intentionally
  **removed** from this workflow's scope — only `app/`+`appv0/` deploy from
  it now, per explicit instruction ("remove other jobs, nothing else should
  deploy").

## SecOps products (`secops/`): Threat Intelligence Platform and Sandbox

The two applications under `secops/` are analyst-facing security operations
products powered by the wider Basyrix decision-automation model. They are
separate from `services/secops-api/`: they do not share its D1 runtime
automatically, are not extra Decision Engine Workers, and should not be counted
among the five independent governance engines.

### `secops/sandbox/` — Basyrix Sandbox / SOC Triage Workbench

A Node.js 20 + Express product with a Basyrix-themed static web UI for
submitting and triaging suspicious artefacts.

**Implemented in the repo:**
- Intake/routing for files, URLs, hashes, and metadata, with a 50 MB in-memory
  upload limit.
- ZIP handling with path traversal filtering and configurable entry, per-file,
  and total extracted-size limits.
- Persistent submission metadata in a JSON-backed `PersistentMap`; raw file
  buffers are intentionally excluded from persistence.
- Pluggable engines: local mock, Lookyloo, CAPE, and Assemblyline.
- Normalised summaries/evidence, local risk scoring, IOC extraction, queue
  metrics, and analyst case state.
- Optional HTTP Basic Auth; unauthenticated if its variables are absent.
- Threat Intelligence Platform publishing contract via DashboardEvent or raw
  payload, with bearer/custom API-key support.

**Infrastructure and plans:**
- Azure Bicep/deployment assets and CAPE red-network lab automation exist.
- The blueprint covers detonation, static/behavioural analysis, graph
  correlation, actor/campaign clustering, prioritisation, hunt pivots, and
  SIEM/SOAR export. Several of those are roadmap capabilities.
- Do not assume the Azure/CAPE environment is deployed or production-ready just
  because scripts and checklists exist.

### `secops/soc-monitor/` — Basyrix Threat Intelligence Platform

A FastAPI backend plus React analyst product intended to become the central SOC
fusion, threat-intelligence, investigation, and operational decision workspace.

**Implemented in the repo:**
- MISP synchronisation, known-feed import, Torq/Cyble ingestion, indicator and
  workflow models, SQLite/Azure SQL storage.
- Sandbox client integration and job/result normalisation.
- Seven dashboard surfaces: SOC Command, Threat Intel, Vulnerability, IOC Feed,
  Workflow Health, Cases, and Sandbox.
- 2D MapLibre and 3D globe visualisations.

**Product boundary and roadmap:**
- It is a fusion and decision layer, not a replacement for Sentinel, Defender
  XDR, Torq, MISP, ServiceNow, Halo, Cyble, or vulnerability tools.
- Torq remains the currently intended primary SOAR/workflow control plane.
- Multi-customer separation, bounded AI context, analyst approvals, and complete
  audit trails are design requirements.
- The Sandbox-to-TI event contract exists, but the live bridge from findings and
  indicators into the Decision Engine gate/audit trail is incomplete.
- Neither SecOps app is included in the main CI workflow; verify test,
  deployment, and live status independently before production claims.

## Polyglot starter services

`services/node-api`, `services/python-api`, `services/dotnet-api` are minimal
single-`/health`-endpoint technical starters, not the real product engine.
All had broken CI and are now fixed:
- Node: typings/lockfile added, Vitest upgraded, build output excluded.
- .NET: missing Xunit import and implicit usings fixed.
- Python: `pyproject.toml` adds project root for plain `pytest` in CI.

## CI

`.github/workflows/ci.yml` has 8 jobs: node-api, python-api, dotnet-api,
app-frontend, and a matrix job for all 5 engines. The FinOps matrix entry runs
its typecheck and all Vitest files, including the FOCUS tests.

`CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` **are** now set as GitHub
repo secrets (plain repository secrets, not environment-scoped) and
`deploy-cloudflare.yml` deploys successfully — see the Pages deployment note
above. This only covers `app/`/`appv0/` Pages deploys; there is still no CI
job that deploys the 5 engine Workers or the legacy monolith. The current CI
also does not test `secops/sandbox/` or `secops/soc-monitor/`.

## TDD convention

New engine behavior is written test-first. Plain Vitest plus the hand-rolled
in-memory fake D1 is used rather than the Workers pool. Existing untested code
is not retrofitted wholesale; it receives tests when touched.

## Open items / not yet done

1. Rewrite stale `README.md`, `spec/00-master-architecture.md`,
   `spec/01-fabric-backbone.md`, and `policy/policy-as-code.md` for the five
   independent engines and wider product suite.
2. ~~Set `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` GitHub secrets.~~
   Done 2026-07-12 — see CI section. Still open: no Workers deploy CI (only
   the 2 Pages sites deploy automatically).
3. AI Ops remains empty and needs test-first product content.
4. FinOps next increments: AWS FOCUS 1.2 S3/Athena ingestion, Azure/GCP adapters,
   R2/Queue large-file ingestion, tenant-configurable thresholds/tag aliases,
   recommendation models, and FOCUS 1.4 invoice/commitment reconciliation.
5. Decide legacy monolith retirement.
6. Update `policy/security-baseline-requirements.md` to point to the separate
   SecurityBaselines repo.
7. Fix 9 stale spec filename cross-references in `AUDIT.md`.
8. Bring `app/_headers` to CSP/security-header parity with `website/_headers`.
9. Add CI for the Threat Intelligence Platform and Sandbox.
10. Complete the Threat Intelligence Platform ↔ Decision Engine policy/audit
    bridge.
11. Confirm and document live deployment status for the TI Platform, Sandbox,
    CAPE, Lookyloo, and Assemblyline.
12. Validate and deploy the new FinOps FOCUS endpoints before marketing them as
    production-live.
13. ~~Add visual designer support (in `app/` and/or `appv0/`) for authoring...~~
    Partly done 2026-07-12 — `app/automation.html` now authors real `condition`
    (branching) nodes and runs live. Still open: no `loop` authoring in either
    app, no `condition` authoring in `appv0/`, no multi-stage (`stages`)
    authoring in either.
14. **Rename and clarify the two deployed Pages sites** — current names are
    confusing:
    - `basyrix-decision-engine` (deploys `app/`) — the original static canvas
    - `basyrix-decision-engine-v2` (deploys `appv0/`) — the API-wired v0 canvas
    The names are misleading ("v2" deploys from `appv0/`; "v0" isn't in the
    name at all). Agree on proper product names (e.g. "Decision Engine Studio",
    "Workflow Designer v0", etc.), rename the Cloudflare Pages projects and
    deploy job names in `.github/workflows/deploy-cloudflare.yml`, and update
    the source directory names (`app/`, `appv0/`) to match.
15. `appv0/` still has no `condition`/`loop`/`stages` authoring and no
    equivalent of `automation.html`'s branching canvas — it only edits the
    flat wf-001/wf-002-style node lanes.
16. The Pages Function service-binding proxy (`app/functions/[[path]].ts`,
    `appv0/functions/[[path]].ts`) only binds to `basyrix-secops-api`. If any
    workflow needs to originate from (not just dispatch into) DataOps,
    GovOps, AI Ops, or FinOps, either add more service bindings + path-prefix
    routing in the Function, or put a single gateway Worker in front of all 5
    engines and bind to that instead.
17. Rotate the Cloudflare API token that was pasted into a prior chat
    transcript in this session (see that session's history) — token value
    intentionally not repeated here.
