# secops-api

SecOps's independent slice of the Decision Engine: DSL compilation, the
`governance.identity.auto_isolate_v2` fail-closed gate, and a D1-backed audit
trail. No shared runtime with the other four engines — `src/engine.ts` here
is a deliberate duplicate of the same file in `dataops-api/`, `govops-api/`,
`aiops-api/`, and `finops-api/`.

## D1 database

Uses `basyrix-audit` — the **existing production database** that was already
bound to the pre-split `basyrix-decision-engine` Worker. It's reused here
rather than replaced, since it already holds (or will hold) real SecOps audit
evidence. The other four engines each got a freshly created, empty D1
database as part of this split.

## Recovery note

This service's logic did not exist in any of the four Basyrix repos before
this commit. It was reconstructed from the deployed bundle of the live,
unversioned `basyrix-decision-engine` Worker — see `services/README.md` for
the full recovery context. Every code path, string, and error message was
preserved from the original; only esbuild's scope-collision variable renames
were cleaned up and type annotations were added back (the compiled bundle
strips all of them).

Before the first deploy from this source, diff `wrangler.toml` against
whatever the live Worker's dashboard configuration actually is — the
`nodejs_compat` flag is inferred from the bundle's polyfills, not confirmed.

## Seeded content

- Policy: `governance.identity.auto_isolate_v2` (v2.1, critical, fail-closed)
- Controls: `dora.ict.art9`, `fca.sysc.13.7` — both mapped to the same policy,
  demonstrating one gate check servicing two regulatory frameworks
- Workflow: `wf-001` — suspicious OIDC token reuse → triage (reason) → gate →
  revoke token + notify SOC (actions) → audit

## API

Same shape as every other engine service: `GET /health`,
`POST /workflows/compile`, `GET/POST /workflows`, `GET /policies`,
`GET /reasoners`, `POST /decisions`, `POST /runs`, `GET /audit`,
`GET /compliance`. See `services/README.md` for the full route table.

## Local development

```bash
cd services/secops-api
npm install
npm run dev
npm run typecheck
```

## Deploy

```bash
npm run deploy
```

Not wired into CI yet — deliberately, until this reconstructed source has
been verified against the live Worker's actual configuration at least once.
