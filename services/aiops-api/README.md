# aiops-api

AI Ops's independent slice of the Decision Engine. Fully functional DSL
compiler, fail-closed gate evaluator, and D1-backed audit trail (own
database: `basyrix-aiops-audit`) — currently running with **zero seeded
policies, controls, or workflows**.

This is a deliberate empty scaffold, not an oversight: no AI Ops policy or
workflow content exists anywhere in the Basyrix platform yet (unlike SecOps,
DataOps, and GovernanceOps, which all had at least one real policy already
defined in the recovered bundle — see `services/README.md`). Rather than
invent plausible-sounding AI Ops content, this service ships ready to receive
real policies once they're written.

`src/engine.ts` is a deliberate duplicate of the same file in `secops-api/`,
`dataops-api/`, `govops-api/`, and `finops-api/` — no shared runtime between
engines.

## API

Same shape as every other engine service (all routes work, just return empty
lists/404s until content is added) — see `services/README.md` for the full
route table.

## Local development / deploy

```bash
cd services/aiops-api
npm install
npm run dev
npm run typecheck
npm run deploy
```
