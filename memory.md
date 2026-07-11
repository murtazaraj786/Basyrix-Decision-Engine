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
- **Basyrix FinOps** — financial-governance automation product engine; currently
  an empty scaffold awaiting product content.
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
| `services/finops-api/` | FinOps | `basyrix-finops-audit` | **Empty scaffold** — no policies/workflows yet |

Each Worker deployment's `src/engine.ts` (DSL compiler, fail-closed policy
evaluator, topological workflow executor, D1 audit read/write, multi-provider
LLM reasoning) is a **verbatim duplicate** across all five — deliberate, not
drift. `src/data.ts` is the only file that actually differs (policies,
controls, workflows, reasoner configs each engine owns). All 5 are deployed
live to Cloudflare and have committed `wrangler.toml` files.

### Core invariants enforced by `compileWorkflow` (not left to workflow authors)
- Every `action` node needs a `requires_gate` pointing at a `gate` node in its
  dependency chain.
- Every path terminates in an `audit` node.
- `rationale_required` on `reason` nodes is fixed `true` — no silent LLM decisions.
- `credential_mode` on action connectors is fixed to `thin_proxy`.
- No dependency cycles.

`evaluatePolicy` and `controlStatus` are **fail-closed**: unresolved
conditions, missing `policy_ref`, or stale audit evidence all deny/drift, never
silently pass.

## The legacy monolith

`services/legacy-monolith-api/` — the **original** combined Worker
(`basyrix-decision-engine`, script id `8eb9368ebb7d4de0a78941d6d55d712f`) that
predates the 5-engine split. It was live in production with real D1/Workers AI
bindings but had **zero source control** for most of this project's history.
Its source was reconstructed by reading the deployed bundle and, in this
session, **verified line-by-line against a fresh pull of the live bundle** —
no discrepancies found. It is **still running in production, untouched**,
separate from the 5 new engines. No decision has been made on retiring it.
Several `wrangler.toml` fields (compatibility_date, exact configured vars)
remain unconfirmed inferences — see that directory's README before
redeploying from this source.

## Frontend (`app/`)

- `index.html` — Decision Engine canvas (workflow editor UI)
- `automation.html` — Hyper-Automation workflow designer (Power Automate/Torq-style
  visual builder: triggers, conditions, branching, live DSL/YAML output, run
  simulation)
- Both have Playwright smoke tests now (`app/test/`, `app/playwright.config.ts`):
  console/network error checks, DOM presence, nav, tab switching, the Simulate
  flow. CDN calls (Google Fonts, lucide icons) are stubbed via `page.route()`
  rather than hit live, for determinism.
- `lucide` CDN script was pinned to `1.24.0` (was unpinned `@latest` — a
  supply-chain/breakage risk flagged in `AUDIT.md`).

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
- A pluggable engine registry for `localMockEngine`, Lookyloo, CAPE, and
  Assemblyline, plus routing by artefact type, requested engine, and sensitivity.
- Normalised engine summaries/evidence references, local risk scoring, IOC
  extraction, queue metrics, and analyst case state.
- Optional HTTP Basic Auth through `APP_AUTH_USER` / `APP_AUTH_PASS`; the app
  logs a warning and is unauthenticated if they are absent.
- A Threat Intelligence Platform publishing contract. By default, sandbox cases
  are mapped to the SOC Monitor `DashboardEvent` schema and sent to
  `/ingest/torq/dashboard-event` with category `Threat Intel`; bearer and custom
  API-key authentication modes are supported, as is raw-payload mode.

**Infrastructure and plans:**
- `infra/` and `scripts/` contain Azure Bicep/deployment assets and CAPE
  red-network lab automation, including host/worker image creation, Windows
  analysis VM setup, known-good reset flows, and custom signatures.
- `docs/threat-intel-platform-blueprint.md` defines the wider target: artefact
  intake, detonation orchestration, static/behavioural analysis, entity and
  campaign knowledge, graph correlation, prioritisation, and SIEM/SOAR export.
  Its graph store, actor/campaign clustering, advanced hunt pivots, and feedback
  learning are roadmap capabilities, not proof of completed production features.
- Do **not** assume the Azure/CAPE environment is currently deployed or production
  ready merely because deployment scripts and checklists exist.

### `secops/soc-monitor/` — Basyrix Threat Intelligence Platform

A FastAPI backend plus React analyst product intended to become the central SOC
fusion, threat-intelligence, investigation, and operational decision workspace.

**Implemented in the repo:**
- FastAPI API with MISP synchronisation, known-feed import support, Torq/Cyble
  dashboard-event ingestion, indicator/workflow models, and a configurable data
  store with SQLite/Azure SQL support.
- Sandbox client integration and normalisation of sandbox jobs/results.
- A React dashboard with seven main surfaces: SOC Command, Threat Intel,
  Vulnerability, IOC Feed, Workflow Health, Cases, and Sandbox.
- 2D MapLibre and 3D globe visualisations for threat activity.

**Product boundary and roadmap:**
- The Threat Intelligence Platform is designed as the analyst-facing fusion and
  decision layer, not a replacement for Microsoft Sentinel, Defender XDR, Torq,
  MISP, ServiceNow, Halo, Cyble, or vulnerability-management tools. It reduces
  operational friction by bringing their curated outputs, decisions, approvals,
  workflows, and evidence into one governed product experience.
- Torq remains the currently intended primary SOAR and workflow control plane.
- The design requires multi-customer separation, bounded AI context, analyst
  approval before destructive actions or external artefact submission, and a
  complete audit trail.
- The central-workbench plan includes alert/incident/case queues, threat intel,
  vulnerability and workflow views, sandbox submissions, analyst history, and a
  future security AI assistant for summarisation, KQL/detection ideas, runbook
  guidance, and customer-update drafting.
- The Sandbox-to-Threat-Intelligence-Platform event contract exists, but the live
  bridge from findings/indicators into the Decision Engine gate and audit trail
  is still incomplete. Treat README language implying that this bridge already
  publishes into the Decision Engine as architectural intent, not confirmed live
  wiring.
- Neither `secops/sandbox/` nor `secops/soc-monitor/` is currently included in the
  repository's main `.github/workflows/ci.yml`. Their test, deployment, and live
  product status must be checked independently before making production claims.

## Polyglot starter services

`services/node-api`, `services/python-api`, `services/dotnet-api` — each a
minimal single-`/health`-endpoint technical starter (**not** the real DSL/policy
product engine — that only exists in the 5 independent engines above and the
legacy monolith). All three had broken CI (see `AUDIT.md` for the original
findings); all three are now fixed:
- **node-api**: added `@types/supertest`, generated `package-lock.json`, bumped
  vitest 2→4 (cleared critical/high CVEs), added `vitest.config.ts` (build
  output was leaking into test discovery).
- **dotnet-api**: added `using Xunit;` and `<ImplicitUsings>enable</ImplicitUsings>`
  to the test project (both were missing, breaking the build).
- **python-api**: found and fixed a real bug the original audit missed — CI runs
  plain `pytest` (not `python -m pytest`), which doesn't add CWD to `sys.path`.
  Added `pyproject.toml` with `pythonpath = ["."]`.

## CI

`.github/workflows/ci.yml` re-enabled (was `.disabled`) with 8 jobs: node-api,
python-api, dotnet-api, app-frontend (Playwright), and a matrix job running
typecheck+test for all 5 engine services. **`CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID` are NOT yet set as GitHub repo secrets** — the separate
`deploy-cloudflare.yml` workflow can't run automatically until they are; all
Cloudflare deploys so far have been done manually via the Cloudflare MCP tools /
a one-time pasted API token (never committed).

The current CI file does **not** test `secops/sandbox/` or
`secops/soc-monitor/`.

## TDD convention (adopted this session, going forward only)

New engine behavior is written test-first from here on — this applies directly
to filling in `aiops-api`/`finops-api` content and to any new policies/
workflows/compiler rules in the other three. Pre-existing untested code
(`data.ts` seed content, Hono routes, anything outside `services/`) is **not**
being retrofitted wholesale — it gets tests when next touched. Test harness:
plain `vitest` + a hand-rolled in-memory fake D1 (`test/fake-d1.ts` per
service) rather than `@cloudflare/vitest-pool-workers` — faster, no
miniflare/workerd dependency, matches the exact SQL surface `engine.ts`
actually issues. See `services/README.md` for full detail.

## Open items / not yet done

1. **`README.md`, `spec/00-master-architecture.md`,
   `spec/01-fabric-backbone.md`, and `policy/policy-as-code.md`** still describe
   the pre-split "one DSL, one gate, one shared audit trail" model. Stale — needs
   a rewrite pass to match the 5-independent-engines architecture and the wider
   Basyrix product suite, including the Threat Intelligence Platform and Sandbox.
2. **CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID** GitHub secrets not set —
   blocks automated deploy via `deploy-cloudflare.yml`.
3. **AI Ops and FinOps engines are empty** — no policies, controls, or
   workflows defined yet. Natural next candidates for test-first development.
4. **Legacy monolith retirement** — not decided. It's fully captured in git
   now, but still the one actually serving production traffic for the
   pre-split routes/assets.
5. **`policy/security-baseline-requirements.md`** is a TODO/roadmap doc (P0
   Intune+MDE, P1 MDC+MDO+MDCA, P2 Purview) — the *actual baseline content* is
   being built in the separate `SecurityBaselines` repo, not here. This repo's
   doc should probably be updated to point at that repo once it exists.
6. **9 stale spec filename cross-references** noted in `AUDIT.md`, not yet fixed.
7. **`app/_headers` CSP** still doesn't have parity with `website/_headers`'s
   full CSP/HSTS/COOP/Permissions-Policy set (the lucide CDN pin addressed the
   *version* risk `AUDIT.md` flagged, not this separate header-hardening gap).
8. **SecOps product CI** — add tests/jobs for `secops/sandbox/` and
   `secops/soc-monitor/`; current green CI does not validate them.
9. **Threat Intelligence Platform ↔ Decision Engine bridge** — live
   policy-gate/audit wiring is still incomplete and should not be presented as
   production-complete.
10. **SecOps product deployment status** — confirm and document whether the
    Threat Intelligence Platform, Sandbox web app, CAPE, Lookyloo, and
    Assemblyline are running anywhere; repository assets alone do not establish
    a live environment.
