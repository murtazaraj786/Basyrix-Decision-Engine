# Basyrix Decision Engine

**"AI can execute. Basyrix authorizes."**

Current focus: **Hyper-Automation** (`app/automation.html`) and the **SecOps
engine** (`services/secops-api/`) — real workflows that compile, gate, run,
and audit against a live Cloudflare Worker. The cross-engine "Fabric"
backbone (one DSL/gate/audit shared across GovernanceOps/AI Ops/SecOps/
DataOps/FinOps) is parked for now — see the note at the top of
`spec/00-master-architecture.md` — until there's a real engine + app + APIs
behind it, not just a canvas demo.

## Structure

```
spec/
  00-master-architecture.md   ← full trace through every layer — cross-engine framing PARKED, see note at top
  01-fabric-backbone.md       ← backbone/cross-engine fabric positioning — PARKED, see note at top
  02-workflow-dsl.md          ← the workflow schema every engine compiles decisions into (still active)
policy/
  policy-as-code.md           ← policy schema, fail-closed default, versioning/rollback (still active)
  compliance-as-code.md       ← maps policies to DORA / FCA SYSC / GDPR / PRA controls, drift detection
builder/
  DecisionEngineBuilder.jsx   ← interactive reference implementation (Canvas / DSL / Policy / Compliance views)
app/
  index.html                  ← thin redirect to automation.html (the real front door)
  fabric.html                 ← the old Decision Engine Canvas (drag-and-drop nodes, live DSL/Policy/
                                 Compliance tabs, in-memory only, no backend) — PARKED, kept but unlinked
  automation.html              ← Hyper-Automation designer — compiles to real Fabric DSL and runs
                                 against the live secops-api engine; saved workflows + run history
                                 persist via automations-api (services/automations-api/)
  council.html                 ← Basyrix Council — shared workspace + deliberated decisions,
                                 wired to council-api (services/council-api/); see llmcouncil.md
  _headers                    ← Cloudflare Pages headers config
secops/
  sandbox/                    ← SecOps Triage Workbench (from Sandbox repo, Basyrix-themed)
    public/index.html           Web UI — sample intake, engine routing, queue, evidence view
    public/styles.css           Basyrix dark theme
    public/app.js               Frontend logic
    engines/                    Pluggable engine registry (localMockEngine, lookyloo, cape, assemblyline)
    services/                   Engine router, analysis, SOC client, intel enrichment
    server.js                   Express server
    infra/                      Azure Bicep + CAPE lab scripts
    scripts/                    PowerShell deploy/validate/teardown
    docs/                       Runbooks, integration contract, threat intel blueprint
  soc-monitor/                ← SOC Monitor / Threat Intel Platform (Basyrix-themed)
    backend/app/main.py         FastAPI — MISP sync, Torq/Cyble ingest, SQLite/Azure SQL store
    backend/requirements.txt
    frontend/src/App.tsx        React 7-tab dashboard (SOC Command, Threat Intel, Vulnerability,
                                IOC Feed, Workflow Health, Cases, Sandbox)
    frontend/src/components/    SocMap (2D MapLibre), SocGlobe (3D globe threat map)
    frontend/src/styles.css     Basyrix dark theme
    schemas/                    JSON schemas for findings, indicators, workflow results, assets
    docs/, integrations/,
    infrastructure/, scripts/
soc-response-atlas/               ← SOC Response Atlas — free, static-first MITRE ATT&CK / D3FEND
                                     SOC response workbench. Separate product from the Fabric DSL
                                     engines/Council/Automations above: Astro static site, YAML
                                     recommendation packs validated with Zod, static JSON/Markdown
                                     API generated at build time, no D1/Workers/auth. Own Cloudflare
                                     Pages project. See soc-response-atlas/README.md.
```

Deploy the app with `npx wrangler pages deploy app --project-name=basyrix-decision-engine` from the repo root.

## Quick Start

```bash
cd services/secops-api   # or dataops-api / govops-api / aiops-api / finops-api / council-api / automations-api / threatops-api
npm install
npm run dev
```

## Tests

`npm test` (vitest) in each `services/*-api` directory, and `npm test` (Playwright) in `app/`. See `.github/workflows/ci.yml` for the full matrix.

## Core model

```
trigger → reason (LLM) → GATE → action → audit
                            │
                    resolves a Policy-as-Code
                    policy, fail-closed if
                    unresolvable
```

Every action, from any engine, passes through a gate. A workflow that skips the gate before an action node fails to compile. A policy that can't resolve its conditions denies by default. A compliance control with no fresh audit evidence in its evaluation window shows `drift`, not `compliant` — silence is treated as unproven.

## SecOps layer

`secops/` plugs the sandbox and SOC monitor into the Decision Engine as the security execution layer:

```
secops/sandbox/     → sample intake, IOC extraction, multi-engine triage
                       engines: localMockEngine (dev), Lookyloo (URLs), CAPE (malware detonation), Assemblyline
secops/soc-monitor/ → MISP/Torq ingest, threat intel, SOC command, live globe threat map
                       publishes findings and indicators back into the Decision Engine audit trail
```

The `sandbox/engines/` registry (`localMockEngine`, `lookyloo`, `cape`, `assemblyline`) is the pluggable execution layer that the Decision Engine DSL references via `engine:` fields on action nodes. SOC Monitor indicators and events feed into the compliance posture via the same `governance.data.*` and `governance.identity.*` policy refs used in the canvas.

Both UIs are Basyrix-themed (dark palette: `--bg:#0A0C10`, `--cyan:#00D9FF`, `--violet:#8B7FFF`).

## Status

- `app/automation.html` — Hyper-Automation designer, compiles + runs real workflows against the live `secops-api` Worker
- `app/council.html` — Basyrix Council, live multi-model deliberation against `council-api`
- `app/fabric.html` — parked Decision Engine Canvas, in-memory only, no backend (see spec note)
- `services/secops-api/` — the real SecOps engine: DSL compiler, fail-closed policy gate, D1 audit trail, 4 policies / 4 workflows (OIDC reuse, brute-force, phishing, ransomware)
- `services/threatops-api/` — the ThreatOps engine: same DSL/gate/audit machinery plus a customer asset inventory + findings/risk-scoring store, 4 policies / 4 workflows (leaked credential, ransomware victim listing, IAB access listing, leaked cloud credential). No crawlers — findings are ingested pre-classified; see its README and `spec/03-threatops-engine.md`
- `secops/sandbox/` — SOC triage workbench, pluggable sandbox engine registry, Azure CAPE infra (parked, future work)
- `secops/soc-monitor/` — FastAPI threat intel backend (backend deploys as a Cloudflare Container, see `secops/soc-monitor/container/`), React 7-tab SOC dashboard, 2D/3D globe. `secops-api` pushes real workflow results to it (`soc-monitor-bridge.ts`) — results-out only so far, see `memory.md`.

Not yet built: adapter auth handshake for external connectors (Power Automate / n8n / Tines), multi-tenant policy inheritance, tenant/correlation IDs on the SOC Monitor bridge, indicators feeding back into the SecOps engine's gate.

See `spec/00-master-architecture.md` for the full build-status table.
