# finops-api

FinOps's independent slice of the Decision Engine. Fully functional DSL
compiler, fail-closed gate evaluator, and D1-backed audit trail (own
database: `basyrix-finops-audit`) — currently running with **zero seeded
policies, controls, or workflows**.

This is a deliberate empty scaffold, not an oversight: no FinOps policy or
workflow content exists anywhere in the Basyrix platform yet. Rather than
invent plausible-sounding cost-governance content, this service ships ready
to receive real policies once they're written.

`src/engine.ts` is a deliberate duplicate of the same file in `secops-api/`,
`dataops-api/`, `govops-api/`, and `aiops-api/` — no shared runtime between
engines.

## API

Same shape as every other engine service (all routes work, just return empty
lists/404s until content is added) — see `services/README.md` for the full
route table.

## Local development / deploy

```bash
cd services/finops-api
npm install
npm run dev
npm run typecheck
npm run deploy
```
