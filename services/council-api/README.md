# council-api

Basyrix Council is the sixth product engine in the Decision Engine suite. It
combines two ideas into one governed service:

1. **Multi-model deliberation** (the [llm-council](https://github.com/karpathy/llm-council)
   pattern): a query goes to every council member independently, members
   anonymously rank each other's answers, and a distinct chairman role
   synthesizes a final answer.
2. **A shared workspace** (the [Tutti](https://github.com/tutti-os/tutti)
   pattern): participants — human or agent, including the council itself —
   share context and a task list instead of each holding their own copy and
   re-explaining state to one another.

See `llmcouncil.md` at the repo root for the full design writeup, including
where this deliberately diverges from both reference projects.

## What makes this a Basyrix product and not a clone

- **`consensus_score` is computed, not self-reported.** The chairman produces
  a synthesized answer with rationale; how much the council actually *agreed*
  is calculated separately from the real peer-ranking data (fraction of
  rankings whose top pick matches the most common top pick) — never taken as
  an LLM's own confidence claim. This is the same "don't trust an
  unverifiable self-report" posture the rest of Basyrix takes toward
  fail-closed policy evaluation.
- **A real governance gate sits between deliberation and consequence.**
  `governance.council.auto_publish_v1` only authorizes treating a synthesis as
  auto-approved when `consensus_score >= 0.7`. Below that, the deliberation
  still runs, still synthesizes, still gets audited — it just isn't
  authorized to trigger anything downstream automatically. Fails closed on an
  unresolved/incomparable score, exactly like every other Basyrix gate.
- **Every response, ranking, and the synthesis are audited to D1**
  (`basyrix-council-audit`) as one deliberation record — not a local JSON
  file (llm-council's approach) and not ephemeral chat history.
- **Goal decomposition is deliberated, not single-model.** Tutti's "goal to
  tasks" feature exists here as `POST /workspaces/:id/decompose`, but the
  breakdown comes from a full council deliberation, not one model's guess.

## API

```text
GET  /health
GET  /policies

POST /council/deliberate           { query, members?, chairman?, gate_policy_ref? }
GET  /council/sessions/:id

POST /workspaces                   { name, participants? }
GET  /workspaces/:id
POST /workspaces/:id/context       { type, content, added_by }
POST /workspaces/:id/tasks         { title, assigned_to? }
PATCH /workspaces/:id/tasks/:taskId { status?, assigned_to? }
POST /workspaces/:id/decompose     { goal, members?, chairman? }
```

`members`/`chairman` default to `DEFAULT_MEMBERS`/`DEFAULT_CHAIRMAN` in
`src/data.ts` (three `workers_ai` members) if omitted — a real deployment
should pass real, distinct members, ideally across providers via the
`openrouter` provider (see below), the same way llm-council mixes vendors.

## Providers

Reuses the multi-provider reasoner pattern from the other five engines
(`workers_ai` / `self_hosted` / `azure_foundry`), plus a fourth,
council-specific provider: **`openrouter`**. OpenRouter is what actually
makes a "council" meaningful — one API key, many vendors' models — matching
llm-council's own design rather than Basyrix's other engines, which only ever
talk to one configured vendor at a time. Requires `OPENROUTER_API_KEY` as a
secret (`wrangler secret put OPENROUTER_API_KEY`); with no live provider
configured, `BASYRIX_REASONER_MODE=auto` falls back to a deterministic mock
reasoner, same as every other engine.

## Independent runtime

Unlike `secops-api`/`dataops-api`/`govops-api`/`aiops-api`/`finops-api`, this
service does **not** duplicate the Fabric DSL's `engine.ts` — a deliberation
(respond → rank → synthesize) is a different execution model from the
gate/action/loop/condition/audit DSL those five compile and run, so forcing
it through the same `engine.ts` would either bend that DSL to fit a shape it
wasn't designed for or bend deliberation to fit a DSL it doesn't need. What
*is* shared in spirit (not in a shared package — still no shared runtime): a
ported, scoped-down copy of the same fail-closed policy evaluator
(`src/policy.ts`), because the "an unresolved condition denies, it never
silently passes" invariant applies here too.

## Not yet implemented

- Live-verified multi-vendor deliberation (openrouter path is implemented and
  tested in mock mode; not yet exercised against a real `OPENROUTER_API_KEY`
  in production).
- Any UI. This is a backend service only — no canvas, no chat interface.
  `app/`/`appv0/` do not proxy to this service yet (see the open items in
  `memory.md` about extending the Pages Function proxy).
- Tutti's fuller feature set: no GUI, no built-in app ecosystem (image
  generation, design, docs, presentations), no multi-device/multi-user "Tutti
  · VM" tier, no live "@"-mention autocomplete — this ships the backend data
  model and API for a shared workspace, not the polished product surface.
- Real-time collaboration (websockets/durable objects) — `GET /workspaces/:id`
  is poll-based, not pushed.
- Deployed and curl-verified in production (implemented and tested locally;
  deployment status must be confirmed the same way every other engine's was —
  see `memory.md`).

## Local development / deploy

```bash
cd services/council-api
npm install
npm run typecheck
npm test
npm run dev
npm run deploy
```
