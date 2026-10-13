# Basyrix Business Operations, starter 0.1

Created 13 October 2026. A proposed enterprise extension to Basyrix, independent of SpyShield and Family.

This package contains a runnable, dependency-free decision core for three non-security workflows and a broader product/build blueprint. It is an integration starter, not a deployed service or complete consulting replacement. It does not include live connectors, AI calls, persistence, authentication or a production UI.

## Run

Requires Node 20 or later. No npm install is needed.

```sh
npm test
npm run demo
```

The demonstration uses invented invoice data, evaluates an exact monetary match, records a separate review and emits a proposal-only task packet. It never sends a payment or changes another system.

## Implemented

- Invoice review: invoice/order/receipt amount and currency checks, duplicate flag and verified-bank requirement.
- Supplier onboarding: identity, bank, contract-review and due-diligence gates.
- Contract renewal: notice deadlines, seat utilisation and inconsistent seat counts.
- Evidence freshness, explicit tenant context, separate reviewer, required permissions, immutable evidence snapshots, bounded approval expiry and an audit event trail in the returned object.
- Explicit missing-evidence and review-required states. Correct flagged facts at the source and re-evaluate; this starter has no override shortcut.

Amounts are integer minor currency units, so GBP 125000 means GBP 1,250.00. Exact amount matching is intentionally conservative; partial deliveries, tax, freight and FX require a future explicit policy and accounting review. No fraud, sanctions, legal or tax conclusion is inferred by this code. The supplier checks consume verified status from an authorised source; they do not perform those checks themselves. Renewal utilisation below 60% is a configurable product hypothesis, currently encoded in this starter.

## Integration with the current repository

Repository inspected: `murtazaraj786/Basyrix-Decision-Engine`, default branch `main`, on 13 October 2026. Current `memory.md`, `CLAUDE.md` and shared auth permissions were read. The repository records Workers Paid, Workers/D1, Council, Automation, shared auth and existing multi-domain engines. Their production readiness is not inferred from their names or historical notes.

Current location: `features/business-operations/`. This is a standalone feature package with its own entry points and CI. It has no imports from the legacy monolith or existing backend services. Future integration should use an explicit adapter boundary rather than embed the feature in the monolith. This core is included on a feature branch for review. It is not a deployed BusinessOps service. Authentication, persistence, API routes, connectors and a work queue remain follow-up implementation work.

1. Follow root and scoped repository instructions. Reuse verified authentication, derive tenant from the server-side auth context, and add an explicit `businessops` surface to the shared role/grant matrix. Do not give all existing security customers automatic finance or HR access.
2. Use source adapters to obtain facts and record-level evidence. Bind each evidence item to the facts it supports, retain source versions/checksums and perform source/permission checks. Browser facts and self-reported `bankVerified` are untrusted.
3. Add tenant-scoped D1 situations, versioned evidence, decisions, approvals, tasks and audit events. The starter's objects are in-memory snapshots, not durable or tamper-proof storage. Use trusted server time. Load decisions from storage before reviewing them.
4. Use optimistic concurrency or atomic conditional transitions for approvals. Persist task dedupe keys with a unique constraint. The packet's key is an identifier, not an exactly-once guarantee.
5. Revalidate source versions and facts immediately before preparing any connector write; invalidate approval on changes. Apply role and tenant checks on each route and queue worker.
6. Call Council to draft an explanation grounded in cited evidence. Store provider/model/prompt version, retrieved evidence and output provenance. Treat generated output as a suggestion; deterministic checks remain authoritative. This starter makes no model calls.
7. Use Automation to prepare a task or draft record first. Later writes need scoped credentials, explicit approved operations, retry/reconciliation, a receipt and verified outcomes. Approval to prepare a task is not authorisation to pay or sign.
8. Build the work queue under the existing authenticated application shell with the current design tokens and icons. Required views: incoming situations, missing evidence, approval queue, source-linked decision, prepared task, measured outcome.
9. Extend CI with tenant-boundary API/store/queue tests, concurrency and retry tests, auth/grant tests and meaningful connector contracts. Follow repository design checks and desktop/mobile review when UI is added.

## Proposed API, not implemented

| Route | Purpose |
| --- | --- |
| POST /businessops/situations | Ingest verified connector events with idempotency and server-derived tenant |
| POST /businessops/situations/:id/evaluate | Create a versioned evidence-backed decision |
| POST /businessops/decisions/:id/review | Approve or reject the exact stored version |
| POST /businessops/decisions/:id/prepare | Create one draft task under the approved policy |
| GET /businessops/situations/:id | Return tenant-scoped evidence, decision and history |
| GET /businessops/outcomes | Show verified effort, cycle-time and realised-value measures |

Read `docs/BLUEPRINT.md` for the five-firm research, opportunities, positioning, commercial experiment and build sequence.

## Feature CI

`.github/workflows/business-operations.yml` runs this feature independently on Node 20, 22 and 24 for pushes to `codex/business-operations-foundation`, relevant pull requests and workflow dispatch. Path filters cover only this feature and its workflow. The main CI workflow is unchanged. The package needs no install step or lockfile because it has no dependencies.

From the repository root:

```sh
npm --prefix features/business-operations test
npm --prefix features/business-operations run demo
```
