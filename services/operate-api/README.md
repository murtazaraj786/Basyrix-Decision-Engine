# operate-api

Basyrix Business Operations (`operate.basyrix.com`, page `app/operate.html`, frontend Worker
`frontends/operate`). The repeatable work finance, operations and data teams buy from consultancies
as managed services, as software with the controls written in:

| Area | What it does | Source |
| --- | --- | --- |
| FP&A | Load any ledger or management-accounts CSV (long Debit/Credit or Amount, or one column per month), auto-map accounts with a confidence score, keep anything unsure in a visible Unmapped line so totals always match the file, learn manual mappings for every later load, consolidate with FX and intercompany eliminations, P&L, budget vs actual, driver-based forecast, pushed insights | `src/csv.ts`, `src/fpa.ts`, `src/reports.ts` |
| Versions | Draft, submitted, approved by a second person, locked. A locked month can never be overwritten; clone to work on a copy | `src/index.ts` (`/operate/fpa/datasets/:id/*`) |
| Operations cases | Invoice review, supplier onboarding, contract renewal (the PR 43 core), month-end close, joiner onboarding, mover transfer, leaver offboarding, policy acknowledgement, customer SLA. Evidence freshness, separate reviewer, explicit recorded exceptions, proposal-only idempotent tasks | `src/packs.ts` |
| Change control | Standard, normal, emergency. Risk score, one or two approvers (never the requester), change windows, freeze windows, collisions on the same system, emergency retrospective approval and post-implementation review | `src/change.ts` |
| RAID | Risks, assumptions, issues, decisions, dependencies. Likelihood x impact with RAG, self-escalation, red risk acceptance by an independent approver, immutable decisions | `src/raid.ts` |
| Data quality | Register a feed with expectations, profile each extract, compare with the last load (schema drift, nulls, volume, duplicates, freshness), open an issue when it fails | `src/dataq.ts` |

Everything is tenant-scoped (always the caller's own tenant, including for the platform admin role)
and every write lands in `op_audit`.

This is not `finops-api`, which is cloud cost governance (FOCUS billing data). This service is
company finance: ledgers, budgets and forecasts.

## Access

Surface `operate` in `services/shared/auth/permissions.ts`:

- `operate`: read, write, approve, execute. Runs the work and can approve a colleague's item.
- `operate_approver`: read and approve only (a controller or change board member).
- `admin`, `tenant_admin`: full. `customer` has no access, so a security customer's analysts do not
  land in their company's ledgers.

Approval also requires being a different person from whoever raised, loaded, submitted or
evaluated the item. That check is in this service, because it is about the item, not the role.

## Develop

```bash
npm ci
npm run typecheck
npm test        # pure engines plus the routes against node:sqlite
```

## Deploy

- D1 database `operate` (ENAM) is bound as `OPERATE_DB`; schema migrates on first use (`src/store.ts`).
- `JWT_SIGNING_SECRET` must match auth-api. `.github/workflows/set-jwt-secret.yml` now includes
  this Worker; running it rotates the secret everywhere and signs everyone out.
- DNS for `operate.basyrix.com`: run "Add app hostname" with hostname `operate.basyrix.com`,
  worker `operate`, apply `true`.

## Limits

8 MB and 250,000 lines per load. Prepared tasks are proposals: nothing is paid, signed, provisioned
or changed in another system. Connectors to accounting packages and HR systems are not built yet;
data arrives as exports.

## HR system import

`POST /operate/hris/import` raises joiner, mover and leaver cases from an HR system. Send `{csv}` for any CSV export, or `{system, payload}` with the API response of `sap-successfactors` (OData EmpJob/EmpEmployment), `sage-hr` (employees, terminated-employees) or `salesforce` (User/custom object query). Optional `mapping` overrides a source field per request. Without `commit: true` it only previews. Cases already raised for the same person, kind and date are skipped, events outside 30 days back and 90 days ahead are skipped, and only references, dates, manager references and a role profile are read: names and pay are never stored. What the HR system cannot confirm (right to work, equipment, access removal) stays on the case as a missing item.

Adapters in `src/connectors.ts` are pure and follow each vendor's published API shape; they have not been run against a live tenant. Live pulls (SuccessFactors OAuth, Sage HR API key, Salesforce connected app), scheduled sync and write-back are not built. Salesforce holds user records rather than HR events, so movers need an event field.
