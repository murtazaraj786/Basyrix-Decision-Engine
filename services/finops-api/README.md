# finops-api

Basyrix FinOps is the independent financial-governance product engine in the
Decision Engine suite. It combines a FOCUS-normalised cost model, deterministic
Policy-as-Code gates, governed workflows, and its own D1 audit trail
(`basyrix-finops-audit`).

The product does not aim to replace AWS Cost Explorer, Azure Cost Management,
GCP Billing, or native recommendation engines. Those systems produce billing,
usage, and optimisation signals. Basyrix converts those signals into governed,
accountable, and auditable operational decisions.

## FOCUS integration

FOCUS is the provider-neutral boundary for cost and usage data:

```text
provider export -> FOCUS ingestion -> Basyrix decision context
                -> reason -> policy gate -> action -> audit
```

Implemented:

- FOCUS 1.2, 1.3, and 1.4 version declarations.
- Cost and Usage ingestion-profile validation.
- Provider-neutral row normalisation.
- Tag and ownership normalisation.
- Currency-safe batch summaries.
- Direct FOCUS policy evaluation with D1 audit evidence.
- Seed policy `governance.finops.focus_cost_ownership_v1`.
- Seed workflow `wf-fin-001` for material unowned-cost remediation.

AWS currently exports FOCUS 1.2, while FOCUS 1.4 is the latest public
specification. The declared source version is retained in every normalised
record.

See [`docs/focus-integration.md`](docs/focus-integration.md) for the schema,
endpoints, examples, limitations, and roadmap.

## API additions

- `GET /focus` — supported versions and profile metadata.
- `POST /focus/normalize` — validate and normalise up to 1,000 Cost and Usage
  rows per request.
- `POST /focus/evaluate` — normalise one row, evaluate a FinOps policy, and write
  the decision to D1.

The standard Decision Engine routes remain available for workflows, policies,
runs, decisions, audit records, reasoners, and compliance controls.

## Product safety boundary

The initial workflow creates an ownership-remediation ticket. It does not stop,
delete, resize, or purchase cloud resources. Destructive or financially binding
actions require explicit approval design, customer-owned execution credentials,
rollback handling, and complete audit evidence before they are introduced.

## Independent runtime

`src/engine.ts` is a deliberate duplicate of the same file in `secops-api/`,
`dataops-api/`, `govops-api/`, and `aiops-api/`. There is no shared runtime or
shared audit database between product engines.

## Local development / deploy

```bash
cd services/finops-api
npm install
npm run typecheck
npm test
npm run dev
npm run deploy
```
