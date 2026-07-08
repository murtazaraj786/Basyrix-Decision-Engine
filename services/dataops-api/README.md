# dataops-api

DataOps's independent slice of the Decision Engine: DSL compilation, the
`governance.data.residency_enforce_v1` fail-closed gate, and its own D1-backed
audit trail. No shared runtime with the other four engines — `src/engine.ts`
here is a deliberate duplicate of the same file in `secops-api/`,
`govops-api/`, `aiops-api/`, and `finops-api/`.

## D1 database

`basyrix-dataops-audit` — created fresh as part of the split into independent
engines (previously, DataOps's audit records would have shared the single
`basyrix-audit` database with every other engine on the pre-split monolith).

## Recovery note

See `services/README.md` for full context: this engine's logic was
reconstructed from the deployed bundle of the live, unversioned
`basyrix-decision-engine` Worker, which had no source in any of the four
Basyrix repos before this commit.

## Seeded content

- Policy: `governance.data.residency_enforce_v1` (v1.0, high severity, fail-closed)
- Controls: `gdpr.art44`, `pra.outsourcing.3.4` — both mapped to the same
  policy
- Workflow: `wf-002` — residency scan finds a region mismatch → assess
  severity (reason) → gate → quarantine workload + notify (actions) → audit

## API

Same shape as every other engine service — see `services/README.md` for the
full route table.

## Local development / deploy

```bash
cd services/dataops-api
npm install
npm run dev
npm run typecheck
npm run deploy
```
