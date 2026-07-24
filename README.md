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
  03-threatops-engine.md      ← ThreatOps architecture and current implementation boundary
policy/
  *.rego                      ← OPA/Rego examples for approval/credential/zone gates
services/
  secops-api/                 ← SecOps Decision Engine Worker (MVP 1 focus)
  dataops-api/                ← DataOps Decision Engine Worker
  govops-api/                 ← GovernanceOps Decision Engine Worker
  aiops-api/                  ← AI Ops Decision Engine Worker
  finops-api/                 ← FinOps Decision Engine Worker
  council-api/                ← Basyrix Council multi-model deliberation Worker
  automations-api/            ← saved workflow persistence for Hyper-Automation
  threatops-api/              ← ThreatOps findings/risk engine + clearnet connectors
secops/
  soc-monitor/                ← SecOps dashboard + threat-intel Worker (legacy path name)
  sandbox/                    ← suspicious artefact triage sandbox (parked/future)
app/
  automation.html             ← Hyper-Automation designer, live against secops-api
  council.html                ← Basyrix Council UI
  fabric.html                 ← parked Decision Engine Canvas demo
```

The `sandbox/engines/` registry (`localMockEngine`, `lookyloo`, `cape`, `assemblyline`) is the pluggable execution layer that the Decision Engine DSL references via `engine:` fields on action nodes. SecOps indicators and events feed into the compliance posture via the same `governance.data.*` and `governance.identity.*` policy refs used in the canvas.

Both UIs are Basyrix-themed (dark palette: `--bg:#0A0C10`, `--cyan:#00D9FF`, `--violet:#8B7FFF`).

## Status

- `app/automation.html` — Hyper-Automation designer, compiles + runs real workflows against the live `secops-api` Worker
- `app/council.html` — Basyrix Council, live multi-model deliberation against `council-api`
- `app/fabric.html` — parked Decision Engine Canvas, in-memory only, no backend (see spec note)
- `services/secops-api/` — the real SecOps engine: DSL compiler, fail-closed policy gate, D1 audit trail, 9 policies / 9 workflows (identity compromise, brute-force, phishing, ransomware, DLP, lateral movement, privilege escalation, C2 beacon, MFA push-bombing)
- `services/threatops-api/` — ThreatOps engine: asset inventory, findings/risk scoring, 4 gated response workflows, GitHub/Pastebin clearnet connectors on a 6-hour cron
- `secops/sandbox/` — SecOps triage workbench, pluggable sandbox engine registry, Azure CAPE infra (parked, future work)
- `secops/soc-monitor/` — serverless SecOps threat-intel Worker, React 7-tab SecOps dashboard, 2D/3D globe. `secops-api` pushes workflow results with tenant/correlation metadata (`soc-monitor-bridge.ts`) — results-out only so far, see `memory.md`.

Not yet built: adapter auth handshake for external connectors (Power Automate / n8n / Tines), multi-tenant policy inheritance, indicators feeding back into the SecOps engine's gate, and full investigation-ID linkage across alerts, indicators, AI decisions, approvals, cases, and audit.

See `spec/00-master-architecture.md` for the full build-status table.
