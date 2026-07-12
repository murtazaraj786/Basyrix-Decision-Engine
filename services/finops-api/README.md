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
provider export -> provider adapter -> FOCUS ingestion -> Basyrix decision context
                                  -> reason -> policy gate -> action -> audit
```

Implemented:

- FOCUS 1.2, 1.3, and 1.4 version declarations.
- Cost and Usage ingestion-profile validation.
- Provider-neutral row normalisation.
- Azure Cost Management adapter for FOCUS CSV/Parquet rows, including numeric
  string coercion and JSON-encoded `Tags` handling.
- Google Cloud Billing adapter for BigQuery FOCUS rows, including BigQuery
  NUMERIC string coercion and ownership extraction from `x_Tags`, `x_Labels`,
  and `x_ProjectLabels` repeated records.
- Tag and ownership normalisation.
- Currency-safe batch summaries.
- Direct FOCUS policy evaluation with D1 audit evidence.
- Seed policy `governance.finops.focus_cost_ownership_v1`.
- Seed workflow `wf-fin-001` for material unowned-cost remediation.

The declared source version is retained in every normalised record. GCP's FOCUS
usage-cost export is currently a preview immutable BigQuery dataset and documents
FOCUS 1.2 conformance gaps. Azure Cost Management supports recurring FOCUS
exports to Azure Storage in CSV or Parquet format.

See [`docs/focus-integration.md`](docs/focus-integration.md) for the schema,
endpoints, examples, limitations, and roadmap.

## API additions

- `GET /focus` — supported versions, adapters, and profile metadata.
- `POST /focus/normalize` — validate and normalise generic FOCUS rows.
- `POST /focus/evaluate` — normalise one generic row, evaluate a policy, and
  write the decision to D1.
- `POST /focus/azure/normalize` — adapt and normalise Azure Cost Management
  FOCUS rows.
- `POST /focus/azure/evaluate` — adapt one Azure row and evaluate it.
- `POST /focus/gcp/normalize` — adapt and normalise GCP BigQuery FOCUS rows.
- `POST /focus/gcp/evaluate` — adapt one GCP row and evaluate it.

The standard Decision Engine routes remain available for workflows, policies,
runs, decisions, audit records, reasoners, and compliance controls.

## Product safety boundary

The initial workflow creates an ownership-remediation ticket. It does not stop,
delete, resize, or purchase cloud resources. Destructive or financially binding
actions require explicit approval design, customer-owned execution credentials,
rollback handling, and complete audit evidence before they are introduced.

The Azure and GCP adapters currently process supplied rows. They do not yet fetch
Azure Storage blobs or query BigQuery directly, and they do not store cloud
credentials.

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
