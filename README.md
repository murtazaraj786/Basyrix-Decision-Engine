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
  mail.html                   ← Basyrix Mail — full webmail portal with a multimedia WYSIWYG
                                 composer and four encryption modes; wired to mail-api
                                 (services/mail-api/). See docs/mail-portal.md
  secure.html                 ← external-recipient decryption page for portal-encrypted mail
                                 (unauthenticated by design — the server cannot read what it serves)
  spyshield.html               ← SpyShield — public mobile-spyware scanner (iPhone sysdiagnose / Android
                                 bug report parsed in-browser, link checker, plans, business console);
                                 wired to spyshield-api (services/spyshield-api/), served at spyshield.basyrix.com
  council.html                 ← Basyrix Council — shared workspace + deliberated decisions,
                                 wired to council-api (services/council-api/); see llmcouncil.md
  _headers                    ← Cloudflare Pages headers config
marketing/
  app/page.tsx               ← cinematic public homepage and launch narrative
  app/globals.css            ← responsive motion system, mobile layouts, reduced-motion support
  public/                    ← canonical Basyrix logo and genuine product captures
  .openai/hosting.json       ← hosted Sites project identity
secops/
  sandbox/                    ← SecOps Triage Workbench (from Sandbox repo, Basyrix-themed)
    public/index.html           Web UI — sample intake, engine routing, queue, evidence view
    public/styles.css           Basyrix dark theme
    public/app.js               Frontend logic
    engines/                    Pluggable engine registry (localMockEngine, lookyloo, cape, assemblyline)
    services/                   Engine router, analysis, SecOps export client, intel enrichment
    server.js                   Express server
    infra/                      Azure Bicep + CAPE lab scripts
    scripts/                    PowerShell deploy/validate/teardown
    docs/                       Runbooks, integration contract, threat intel blueprint
  soc-monitor/                ← SecOps dashboard / Threat Intel Platform (legacy path, Basyrix-themed)
    backend/app/main.py         FastAPI — MISP sync, Torq/Cyble ingest, SQLite/Azure SQL store
    backend/requirements.txt
    frontend/src/App.tsx        React 7-tab dashboard (SecOps Command, Threat Intel, Vulnerability,
                                IOC Feed, Workflow Health, Cases, Sandbox)
    frontend/src/components/    SecOps map/globe visualisations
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
munchkin/                         ← Munchkin — chat-first SecOps AI agent (Python, Claude API). Payload
                                     decoding, static file/code analysis, log hunting, CVE/dependency intel,
                                     scoped exposure checks, and a parallel minion swarm. Every tool call
                                     passes a fail-closed policy-as-code gate and lands in a hash-chained
                                     audit log. Self-contained; see munchkin/README.md.
```

Deploy the app with `npx wrangler pages deploy app --project-name=basyrix-decision-engine` from the repo root.

## Quick Start

```bash
cd services/secops-api   # or dataops-api / govops-api / aiops-api / finops-api / council-api / automations-api / threatops-api / mail-api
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

`secops/` plugs the sandbox and SecOps dashboard into the Decision Engine as the security execution layer:

```
secops/sandbox/     → sample intake, IOC extraction, multi-engine triage
                       engines: localMockEngine (dev), Lookyloo (URLs), CAPE (malware detonation), Assemblyline
secops/soc-monitor/ → SecOps dashboard: MISP/Torq ingest, threat intel, command view, live globe threat map
                       publishes findings and indicators back into the Decision Engine audit trail
```

### Security baselines

The Microsoft security baselines from the separate
[SecurityBaselines](https://github.com/murtazaraj786/SecurityBaselines) repo (Intune,
Defender for Endpoint / Office 365 / Cloud Apps, Purview) are extracted into
`services/secops-api/src/baselines.generated.ts` at build time by
`services/secops-api/scripts/build-baselines.mjs` — 183 baseline files, each with its
source path and sha256 — and joined to 24 hand-authored fail-closed posture policies in
`baselines.ts`. Facts are generated; severity, policy mapping and compliance controls are
hand-held, so a regeneration can't rewrite a signed-off judgment.

Served at `/baselines*` and surfaced in two places: a **Baselines** tab in the SecOps
dashboard (`app/monitor.html`, catalog + posture + coverage) and one in the Decision
Engine canvas (`app/fabric.html`, per-product coverage and posture). Both reach
`secops-api` through their frontend Worker's `SECOPS_API` binding.

A posture policy nobody has evaluated reads `unproven`, never `compliant`, and catalog
items no policy claims are reported as `unmapped` rather than counted as covered.
Evidence is currently caller-supplied attestation — the Microsoft Graph / Entra connector
that would make it observation, and deploy baselines rather than only check them, is
specified in `policy/security-baseline-requirements.md`.

The `sandbox/engines/` registry (`localMockEngine`, `lookyloo`, `cape`, `assemblyline`) is the pluggable execution layer that the Decision Engine DSL references via `engine:` fields on action nodes. SecOps indicators and events feed into the compliance posture via the same `governance.data.*` and `governance.identity.*` policy refs used in the canvas.

Both UIs are Basyrix-themed (dark palette: `--bg:#0A0C10`, `--cyan:#00D9FF`, `--violet:#8B7FFF`).

## Status

- `marketing/` — investor-grade public homepage with cinematic Signal → Policy → Action → Evidence storytelling, real product captures, responsive mobile layouts, and accessible reduced-motion behavior
- `app/automation.html` — Hyper-Automation designer, compiles + runs real workflows against the live `secops-api` Worker
- `app/council.html` — Basyrix Council, live multi-model deliberation against `council-api`
- `app/fabric.html` — parked Decision Engine Canvas, in-memory only, no backend (see spec note)
- `services/secops-api/` — the real SecOps engine: DSL compiler, fail-closed policy gate, D1 audit trail, 11 policies / 11 workflows (identity compromise, brute-force, phishing, ransomware, DLP, lateral movement, privilege escalation, C2 beacon, MFA push-bombing, Intune baseline drift, MDE protection regression), plus the security baselines layer below
- `services/threatops-api/` — the ThreatOps engine: same DSL/gate/audit machinery plus a customer asset inventory + findings/risk-scoring store, 4 policies / 4 workflows (leaked credential, ransomware victim listing, IAB access listing, leaked cloud credential). GitHub/Pastebin clearnet connectors run on a 6-hour cron; see its README and `spec/03-threatops-engine.md`
- `secops/sandbox/` — SecOps triage workbench, pluggable sandbox engine registry, Azure CAPE infra (parked, future work)
- `secops/soc-monitor/` — serverless SecOps threat-intel Worker, React 7-tab SecOps dashboard, 2D/3D globe. `secops-api` pushes real workflow results to it with tenant/correlation metadata (`soc-monitor-bridge.ts`, legacy filename) — indicators-in and full investigation linkage remain open, see `memory.md`.

Not yet built: Entra ID auth, adapter auth handshake for external connectors (Power Automate / n8n / Tines), multi-tenant policy inheritance, indicators feeding back into the SecOps engine's gate, and full investigation-ID linkage.

See `spec/00-master-architecture.md` for the full build-status table.
