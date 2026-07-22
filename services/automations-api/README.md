# automations-api

Persistence for `app/automation.html` (the Hyper-Automation designer): named,
saved workflow definitions and a history of runs against each one. Added
2026-07-22 because the designer's canvas state previously lived only in
browser memory — a refresh (or closing the tab) lost everything, and there
was no way to see "what did this actually do the last time it ran."

## What this is not

This service does **not** compile or execute Fabric DSL — `secops-api` still
owns `/workflows/compile` and `/runs`, and `app/automation.html` still calls
those directly for that. `automations-api` only stores and retrieves the
JSON the designer built (`workflow`, opaque to this service) and logs a
one-line summary of each run's outcome. It has no `engine.ts`, no DSL
compiler, no policy gate — a CRUD persistence layer is a different shape
from the other engines' `trigger → reason → gate → action → audit` pipeline,
so it doesn't force-fit into that pattern (same reasoning as `council-api`
not duplicating `engine.ts` — see `llmcouncil.md`).

## API

```text
GET    /health

GET    /automations                 -> [{ id, name, updated_at }, ...]
POST   /automations                 { name, trigger_event?, workflow }
GET    /automations/:id             -> full saved record (workflow parsed back to JSON)
PUT    /automations/:id             { name?, trigger_event?, workflow? }
DELETE /automations/:id

POST   /automations/:id/runs        { halted, summary }
GET    /automations/:id/runs        -> run history, newest first
```

Deleting a saved workflow also deletes its run history. `workflow` is stored
and returned opaquely — this service never inspects its shape, so it has no
opinion on what a valid Fabric DSL workflow looks like; that validation
happens at `secops-api`'s `/workflows/compile`, same as before this service
existed.

## D1 database

`basyrix-automations` — two tables: `saved_workflows` (one row per named
workflow, mutable) and `workflow_runs` (append-only, one row per logged run).

## Frontend integration

`app/automation.html` gained three controls: **Workflows** (lists saved
workflows, with Load/Delete), **Save** (creates or updates the current
canvas's saved record), and an automatic run-history log entry after every
`Simulate` that actually reaches the live engine (fire-and-forget — a
logging failure never blocks or fails the run itself). Wired via
`app/functions/[[path]].ts`'s `AUTOMATIONS_API` service binding, same
same-origin/no-CORS proxy pattern the other two pages already use.

## Not yet implemented

- Versioning / history of a saved workflow's own definition (only its run
  history is tracked — editing and re-saving overwrites the previous
  definition with no diff or rollback).
- Sharing/permissions — every saved workflow is visible to anyone who can
  reach this Worker; there's no per-user or per-team scoping.
- Deployed and curl-verified in production (implemented and tested locally;
  deployment status must be confirmed the same way every other engine's
  was — see `memory.md`).

## Local development / deploy

```bash
cd services/automations-api
npm install
npm run typecheck
npm test
npm run dev
npm run deploy
```
