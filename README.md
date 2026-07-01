# Basyrix Decision Engine

**"AI can execute. Basyrix authorizes."**

v0 architecture for Basyrix's universal orchestration and governance engine - the backbone underneath GovernanceOps, AI Ops, SecOps, DataOps, and FinOps. One DSL, one gate mechanism, one audit trail, shared across all five engines.

Polyglot starter monorepo for decision-engine services.

## Services

- `services/node-api`: Node.js + TypeScript (Express)
- `services/python-api`: Python (FastAPI)
- `services/dotnet-api`: .NET 8 Minimal API

## Structure

```
spec/
  00-master-architecture.md   ← start here — full trace through every layer
  01-fabric-backbone.md       ← positioning + backbone/cross-engine fabric framing
  02-workflow-dsl.md          ← the workflow schema every engine compiles decisions into
policy/
  policy-as-code.md           ← policy schema, fail-closed default, versioning/rollback
  compliance-as-code.md       ← maps policies to DORA / FCA SYSC / GDPR / PRA controls, drift detection
builder/
  DecisionEngineBuilder.jsx   ← interactive reference implementation (Canvas / DSL / Policy / Compliance views)
website/
  index.html                  ← production marketing site (self-contained, deploy as-is)
  _headers                    ← Cloudflare Pages headers config
  favicon.ico, icon-*.png, og-image.png
app/
  index.html                  ← Decision Engine app — vanilla JS, no build step, no React runtime
                                 Canvas is a live editor: add/reorder/delete nodes per lane, edit
                                 title/subtitle/lane/engine and detail fields, DSL tab regenerates live.
                                 State is in-memory only (no persistence, no backend yet).
  _headers                    ← Cloudflare Pages headers config
```

Deploy the site with `npx wrangler pages deploy website --project-name=basyrix` from the repo root.
Deploy the app with `npx wrangler pages deploy app --project-name=basyrix-decision-engine` from the repo root.

## Quick Start

### Node API

```bash
cd services/node-api
npm install
npm run dev
```

### Python API

```bash
cd services/python-api
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8001
```

### .NET API

```bash
cd services/dotnet-api/Basyrix.DecisionEngine.Api
dotnet run --urls http://localhost:8002
```

## Tests

- Node: `npm test` in `services/node-api`
- Python: `pytest` in `services/python-api`
- .NET: `dotnet test` in `services/dotnet-api`

## Core model

```
trigger → reason (LLM) → GATE → action → audit
                            │
                    resolves a Policy-as-Code
                    policy, fail-closed if
                    unresolvable
```

Every action, from any engine, passes through a gate. A workflow that skips the gate before an action node fails to compile. A policy that can't resolve its conditions denies by default. A compliance control with no fresh audit evidence in its evaluation window shows `drift`, not `compliant` — silence is treated as unproven.

## Status

v0 - architecture and interactive prototype complete. `app/` now has a live in-browser workflow editor (Canvas add/edit/reorder/delete, editable Inspector, live DSL). Not yet built: persistence/backend wiring for the app, the adapter auth handshake for external connectors (Power Automate / n8n / Tines), multi-tenant policy inheritance.

See `spec/00-master-architecture.md` for the full build-status table.
