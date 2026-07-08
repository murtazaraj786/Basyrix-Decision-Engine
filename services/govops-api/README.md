# govops-api

GovernanceOps's independent slice of the Decision Engine: DSL compilation,
the `governance.policy_change_approval` fail-closed meta-gate (the gate that
governs edits to policies themselves), and its own D1-backed audit trail.
No shared runtime with the other four engines — `src/engine.ts` here is a
deliberate duplicate of the same file in `secops-api/`, `dataops-api/`,
`aiops-api/`, and `finops-api/`.

## D1 database

`basyrix-govops-audit` — created fresh as part of the split into independent
engines.

## Recovery + gap-fill note

The `governance.policy_change_approval` policy and its reasoner config
already existed in the recovered bundle (see `services/README.md`), but no
workflow anywhere ever used it — it was dead data. `wf-003` was added here
to actually exercise it: a policy-change ticket gets reviewed, gated, applied,
and notified, closing that gap.

One nuance carried over from the original design, not introduced here: the
policy's second condition checks `change_review.approver_role`, but a reason
node's output shape is only `{decision, confidence, rationale}` — an LLM
reasoner never fabricates *who* approved something. Callers of `POST /runs`
must supply `approver_role` via `reason_outputs.change_review` explicitly
(alongside `decision`/`confidence`/`rationale`) rather than relying on the
reasoner to produce it.

## Seeded content

- Policy: `governance.policy_change_approval` (v1.0, critical, fail-closed)
- Controls: none yet — honest empty state, no compliance framework has been
  mapped to this policy
- Workflow: `wf-003` — policy change ticket → review (reason) → gate →
  apply + notify (actions) → audit

## API

Same shape as every other engine service — see `services/README.md` for the
full route table.

## Local development / deploy

```bash
cd services/govops-api
npm install
npm run dev
npm run typecheck
npm run deploy
```
