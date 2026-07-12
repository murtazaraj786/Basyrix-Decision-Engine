# Claude Code Prompt — Basyrix MVP 1

You are the lead implementation engineer for **Basyrix Decision Engine SecOps MVP 1**.

Read these files first:

- `memory.md`
- `docs/mvp1-go-to-market.md`
- `services/secops-api/README.md`
- `secops/soc-monitor/TODO.md`
- `secops/soc-monitor/docs/planning/central-analyst-workbench-plan.md`
- `secops/soc-monitor/backend/app/main.py`
- `services/secops-api/src/data.ts`
- `app/automation.html`

## Product direction

The primary go-to-market product is **Basyrix Decision Engine SecOps**.

The goal is not to replace SOC analysts. The goal is to reduce alert fatigue, repetitive triage, cognitive load, and burnout while keeping people in control of consequential decisions.

AI is part of MVP 1. AI should correlate, summarise, prioritise, generate KQL, and recommend next steps. AI must not independently authorise high-impact actions. Every consequential action must pass through a deterministic policy gate and human approval where required.

AI Ops is represented inside MVP 1 as an AI-governance evidence layer: model/provider, reasoner and prompt versions, bounded context sources, output, confidence, rationale, policy result, approval state, execution result, and final audit record.

## Primary golden path

Implement and validate this end-to-end workflow:

```text
Sentinel / Defender / Torq alert
  -> operational-situation correlation
  -> TI and identity enrichment
  -> bounded AI investigation summary
  -> confidence, rationale, KQL, and recommended next action
  -> deterministic SecOps policy gate
  -> human approval or simulation mode
  -> Hyper Automation action
  -> investigation, audit, and compliance evidence
```

The first concrete use case is **compromised identity response**. Phishing/malware triage is second.

## Required approach

1. Inspect the current repository state and do not assume planning documents equal working code.
2. Preserve the five-engine architecture and the existing engine invariants.
3. Work test-first for engine and API behaviour.
4. Reuse existing MISP, Torq, sandbox, Decision Engine, D1, and Hyper Automation code.
5. Do not build replacement SIEM, SOAR, EDR, ITSM, CMDB, or broad connector-marketplace functionality.
6. Do not perform destructive actions against real customer systems. Use simulation or explicit approval-required adapters.
7. Keep tenant IDs and correlation IDs first-class throughout every data flow.
8. Make all AI context bounded and auditable. Never silently send entire tenant datasets to a model.
9. Treat authentication, RBAC, tenant isolation, safe malware handling, and audit linkage as launch requirements, not cleanup.
10. Avoid broad refactors unless they are necessary for the golden path.

## Work order

### Phase A — Repository truth and design

- Compare `docs/mvp1-go-to-market.md` against current implementation.
- Produce a concise gap matrix: implemented, partial, placeholder, absent, blocked.
- Identify the minimum file-level changes for the golden path.
- Record architecture decisions before coding where multiple valid approaches exist.

### Phase B — Shared operational situation

Create a canonical `OperationalSituation` model linking:

- tenant/customer
- alerts and incidents
- entities and identities
- IOCs
- assets where available
- sandbox jobs and verdicts
- workflow results
- AI decisions
- policy and approval results
- cases
- audit/compliance evidence

Use stable IDs and correlation IDs. Add validation and tests.

### Phase C — SOC Monitor to Decision Engine bridge

- Add an explicit bridge from the SOC Monitor to `services/secops-api`.
- Build a bounded AI context packet for a selected situation.
- Add AI summary, prioritisation, KQL suggestion, and next-action recommendation.
- Persist AI provenance and rationale.
- Submit the decision into a deterministic SecOps policy and workflow run.
- Store the returned run, gate, action, and audit results against the same investigation ID.

### Phase D — Compromised identity workflow

- Reuse and extend `governance.identity.auto_isolate_v2` and `wf-001` where appropriate.
- Support representative Sentinel/Defender/Torq identity-alert input.
- Add simulation or approval-required containment.
- Add SOC notification and case-note output.
- Map the workflow to compliance evidence.
- Cover allow, deny, low-confidence, missing-evidence, and analyst-rejection paths.

### Phase E — Product boundary hardening

- Add or complete Entra ID authentication.
- Add RBAC.
- Enforce tenant scoping at API and storage layers.
- Add signed webhook validation and secrets handling.
- Confirm malware-safe sandbox upload handling.
- Add structured logging, health reporting, rate limiting, and failure visibility.
- Add CI/deployment coverage for SOC Monitor and Sandbox.

### Phase F — Analyst experience

Build the minimum useful screens:

- Operational-situation queue
- Investigation detail
- AI summary and evidence
- Recommended action and approval state
- Workflow/audit timeline
- Compliance evidence
- AI governance/provenance
- Operational-relief metrics

Do not spend time on decorative dashboards before the golden path works.

## Required validation

Run the repository’s relevant tests and add missing tests for:

- tenant isolation
- correlation and deduplication
- bounded AI context
- AI provenance persistence
- policy allow and deny
- human approval and rejection
- simulation mode
- audit/compliance linkage
- sandbox/TI linkage
- failed external integrations
- no cross-tenant data leakage

## Deliverables

1. Working code for the golden path.
2. Tests and CI updates.
3. Updated documentation reflecting actual behaviour.
4. A demo seed or script showing compromised identity response.
5. A final launch-readiness report with:
   - completed items
   - remaining blockers
   - exact commands run
   - test results
   - deployment status
   - security caveats

Begin by reading the listed files and producing the gap matrix. Then implement the highest-leverage P0 items without waiting for further confirmation. Do not expand scope beyond `docs/mvp1-go-to-market.md`.