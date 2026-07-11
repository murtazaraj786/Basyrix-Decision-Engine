# legacy-monolith-api

The original pre-split Basyrix Decision Engine: DSL compilation, fail-closed
Policy-as-Code evaluation, gated workflow execution, and a D1-backed audit
trail with compliance drift detection -- deployed as a single Cloudflare
Worker (`basyrix-decision-engine`) that also serves `app/` (the Decision
Engine canvas + Hyper-Automation designer) as static assets for any route
the API doesn't claim.

**This Worker is still live in production, unchanged, right now.** It
predates and is superseded by the five independent engines in
`services/{secops,dataops,govops,aiops,finops}-api/`, which were split out
of this same reconstructed source. No decision has been made to retire this
Worker -- it keeps serving real traffic against the real `basyrix-audit` D1
database. This directory exists purely to finally get its source into
version control; it is a historical/documentation capture, not a service
under active development.

## Recovery and verification history

This source did not exist in any Basyrix repo before this commit. The
Worker was already live in the connected Cloudflare account -- real D1
database (`basyrix-audit`), real Workers AI binding -- with no corresponding
`src/`, `wrangler.toml`, or commit history anywhere.

1. **First reconstruction (earlier session):** `src/engine.ts`, `src/data.ts`,
   and `src/index.ts` were built by reading the deployed, bundled JavaScript
   back into TypeScript: every code path, string, and error message was
   preserved; only esbuild's scope-collision variable renames (`error3`,
   `context2`, `config2`, etc.) were cleaned up, and type annotations were
   added back since the compiled bundle strips all of them. That session
   explicitly flagged the result as unverified against the live Worker.

2. **Verification (this session, 2026-07-11):** a fresh pull of the actual
   deployed bundle (`workers_get_worker_code` for script id
   `8eb9368ebb7d4de0a78941d6d55d712f`) was diffed line-by-line against the
   reconstruction. **Result: no discrepancies.** Every route, string, error
   message, and code path in `src/engine.ts`, `src/data.ts`, and
   `src/index.ts` matches the live bundle exactly, modulo the same
   esbuild variable renames the original recovery README already called
   out. `src/env.ts` has no bundle counterpart to diff against because it's
   type-only (Cloudflare bindings' TypeScript interface) and compiles away
   entirely -- it was cross-checked instead against the identical `Env`
   shape used by `services/secops-api/src/env.ts`, one of the five split
   engines descended from this same source.

## What's confirmed vs. inferred (`wrangler.toml`)

This session had **no Cloudflare API token**, so `compatibility_date`,
actual configured `[vars]`, and any routes/custom domains could not be
pulled from the dashboard. What could and couldn't be confirmed from the
bundle content itself:

- **Confirmed:** the `nodejs_compat` compatibility flag is genuinely active
  in production -- the live bundle contains unenv's Node.js polyfills
  (`process`, `console`, `tty`, `stream`, `events`), which wrangler only
  injects when that flag is set.
- **Confirmed:** the D1 binding (`AUDIT_DB` -> `basyrix-audit`,
  `f61565d8-7dd5-43eb-b17c-df63b453be32`), matched independently via
  `d1_databases_list`.
- **Confirmed:** a Workers AI binding named `AI` is required by the code
  (`env.AI.run(...)` in `engine.ts`).
- **Confirmed:** an `ASSETS` binding serving a static directory is required
  by the code (`app.notFound((c) => c.env.ASSETS.fetch(c.req.raw))`).
- **Inferred, NOT confirmed:** `compatibility_date` (`"2025-04-01"` is a
  placeholder carried over from the first reconstruction -- the bundle does
  not encode this value).
- **Inferred, NOT confirmed:** whether any compatibility flags *besides*
  `nodejs_compat` are set.
- **Inferred, NOT confirmed:** the exact `[assets].directory` path wrangler
  was pointed at for the live deploy (only that *an* ASSETS binding exists
  and is used).
- **Inferred, NOT confirmed:** the actual configured `[vars]` values.
  `BASYRIX_LLM_PROVIDER`, `BASYRIX_LLM_MODEL`, and `BASYRIX_REASONER_MODE`
  in this `wrangler.toml` are the code's own `??` fallback **defaults**
  (see `resolveReasoner`, `providerConfigured` in `engine.ts`, and the
  `/reasoners` routes in `index.ts`), reproduced as a documented starting
  point -- not a read-out of what's actually configured in the dashboard.
  Production may have different values set, or none (in which case these
  are exactly what it falls back to).

**Do not `wrangler deploy` from this source without first re-confirming the
inferred fields above against the actual dashboard config.** Deploying with
a wrong compatibility flag, a missing var, or a stale asset path could break
the live service this Worker is still serving.

## API

| Route | Description |
|---|---|
| `GET /health` | Liveness check |
| `POST /workflows/compile` | Compile a raw DSL document, returns compile errors or the compiled workflow |
| `GET /workflows` / `GET /workflows/:id` | List / fetch compiled workflows (currently the two seeded in `data.ts`) |
| `GET /policies` / `GET /policies/:id` | List / fetch Policy-as-Code policies |
| `GET /reasoners` / `GET /reasoners/:ref` | List / fetch reasoner (LLM) configs per policy ref |
| `POST /decisions` | Evaluate a policy against an arbitrary context, writes an audit record |
| `POST /runs` | Execute a full workflow (by `workflow_id` or inline `workflow`) against a `trigger_event`, optionally overriding `reason_outputs` for deterministic testing |
| `GET /audit` | List audit records, filterable by `workflow_id` / `policy_id` |
| `GET /compliance` / `GET /compliance/:id` | Compliance control status, derived from audit evidence freshness (`compliant` / `drift` / `gap`) |

Any unmatched route falls through to `ASSETS` (`app/`).

## Core invariants (enforced by `compileWorkflow`, not left to the workflow author)

- Every `action` node needs a `requires_gate` pointing at a `gate` node in its dependency chain — a workflow that skips the gate fails to compile.
- Every path terminates in an `audit` node — every run must write to lineage.
- `rationale_required` on `reason` nodes is fixed `true` — no silent LLM decisions.
- `credential_mode` on action connectors is fixed to `thin_proxy`.
- No dependency cycles.

`evaluatePolicy` and `controlStatus` are fail-closed: an unresolved condition,
a missing `policy_ref`, or audit evidence older than the control's
`evaluation_window_minutes` all deny/drift rather than silently pass.

## Relationship to `services/{secops,dataops,govops,aiops,finops}-api/`

Those five Workers were split out of this same reconstructed source and are
now fully independent (separate D1 databases, no shared runtime). This
directory is the original, unsplit monolith that is still the one actually
serving production traffic. See `services/README.md` for the split's
history and rationale.

## Local development

```bash
cd services/legacy-monolith-api
npm install
npm run dev        # wrangler dev, local D1 + AI simulation
npm run typecheck
```

## Deploy

```bash
npm run deploy      # wrangler deploy — publishes over the live Worker
```

Not wired into CI. See "What's confirmed vs. inferred" above before ever
running this against production.
