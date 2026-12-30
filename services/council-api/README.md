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
- **Every response, ranking, verification, and the synthesis are audited to
  D1** (`basyrix-council`) as one deliberation record — not a local JSON file
  (llm-council's approach) and not ephemeral chat history.
- **Goal decomposition is deliberated, not single-model.** Tutti's "goal to
  tasks" feature exists here as `POST /workspaces/:id/decompose`, but the
  breakdown comes from a full council deliberation, not one model's guess.

## API

```text
GET  /health
GET  /policies
GET  /council/models              hosted catalogue, defaults, retired/unlisted Workers AI IDs

POST /council/deliberate           { query, members?, chairman?, gate_policy_ref?, api_keys? }
GET  /council/sessions/:id

GET  /council/chat                 get-or-create the shared group chat thread (well-known id "main")
POST /council/chat                 { message, members?, api_keys? }

POST /workspaces                   { name, participants? }
GET  /workspaces/main               get-or-create the shared workspace (well-known id "main")
GET  /workspaces/:id
POST /workspaces/:id/context       { type, content, added_by }
POST /workspaces/:id/tasks         { title, assigned_to? }
PATCH /workspaces/:id/tasks/:taskId { status?, assigned_to? }
POST /workspaces/:id/decompose     { goal, members?, chairman?, api_keys? }
```

`members`/`chairman` default to `DEFAULT_MEMBERS`/`DEFAULT_CHAIRMAN` in
`src/data.ts` (five distinct current Workers AI members and a separate chairman, including GLM 5.3 and DeepSeek V4.1 Flash on Workers Paid; the GPT-OSS 20B low-effort chat fallback remains low-cost) if omitted. [Cloudflare retired multiple October defaults on 20 November 2026](https://developers.cloudflare.com/changelog/post/2026-11-05-planned-model-deprecations/). Known retired Workers AI selections return 422 before any provider call or chat write. Change the saved panel under Connection setup → Council and Chat or explicitly reset to defaults; existing saved model choices are never silently swapped. `GET /council/models` includes the currently offered hosted catalogue and a `retired_workers_ai` list. The exact Llama 3.1 8B Fast variant is no longer listed in the live catalogue (although a bounded direct request on 24 December succeeded), so it is no longer offered or used by default; existing explicit choices are warned about, not falsely reported as retired or automatically changed. `unlisted_workers_ai` reports those identifiers separately.

`api_keys: { anthropic?, openai?, openrouter? }` on the two deliberation
routes lets a caller bring its own key for that single request instead of
relying on this deployment's own `wrangler secret` values — see "Providers"
below. Never persisted: the D1 record only ever stores the resulting
`members`/`responses`/`rankings`/`synthesis`/`verifications`, never the keys
used to produce them.

A deliberation record now also includes `verifications` and
`verification_score` — a fourth, independent fact-checking stage after the
chairman's synthesis (see "What makes this a Basyrix product" above). The
seed `governance.council.auto_publish_v1` policy requires both
`consensus_score >= 0.7` **and** `verification_score >= 0.7`.

## Shared group chat vs. deliberation

`/council/chat` and `/council/deliberate` are two different shapes on purpose. Deliberation
(`runCouncil`) is the governed pipeline: independent responses → anonymized ranking → chairman
synthesis → independent verification → fail-closed gate — built for a question that needs an
authorized answer. Chat (`src/chat.ts`) is a plain, fast group conversation: every model sees the
whole transcript (including what every other model just said, labeled by model id) and replies in
its own plain-text voice — no ranking, no synthesis, no gate. That visible cross-model
conversation is the "collaboration" — a model can react to or build on another model's last reply
without any manual copy-pasting between them. Same shared-thread pattern as the "main" workspace
(`GET /council/chat` is get-or-create on the well-known id `"main"`).

## Providers

Reuses the multi-provider reasoner pattern from the other five engines
(`workers_ai` / `self_hosted` / `azure_foundry`), plus two native integrations
and a catch-all:

- **`anthropic`** — calls the Messages API directly (`ANTHROPIC_API_KEY`).
- **`openai`** — calls `chat/completions` directly (`OPENAI_API_KEY`).
- **`openrouter`** — one API key, many vendors' models, for whichever
  provider isn't worth a dedicated integration (`OPENROUTER_API_KEY`).

Each key can be set as a deployment-wide `wrangler secret`, or supplied
per-request via `api_keys` on `/council/deliberate` and
`/workspaces/:id/decompose` (BYOK — see API above). With no live provider
configured either way, `BASYRIX_REASONER_MODE=auto` falls back to a
deterministic mock reasoner, same as every other engine.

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

## SecOps integration

`services/secops-portal` now calls `POST /council/deliberate` via its
`POST /indicators/:id/council-review` endpoint. The call is server-to-server
(Worker→Worker), so no CORS header is needed on council-api. The indicator's
type, value, source, threat level, confidence, region, and last-seen timestamp
are assembled into a structured triage query automatically — the analyst just
presses the "Council review" button on any IOC in the dashboard's IOC Feed tab.
The deliberation result (synthesis, consensus score, verification score) is
persisted in soc-monitor's D1 `council_reviews` table and displayed inline in
the card.

The `COUNCIL_API_URL` var in soc-monitor's `wrangler.toml` defaults to
`https://basyrix-council-api.basyrix.workers.dev` and controls which council-api
deployment is called.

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

### Azure Foundry compatibility

The optional `azure_foundry` provider now uses Microsoft's [OpenAI v1 inference API](https://learn.microsoft.com/en-us/azure/ai-foundry/how-to/model-inference-to-openai-migration) by default. Set `AZURE_FOUNDRY_ENDPOINT` to the Azure resource HTTPS origin (or explicit `/openai/v1` path), `AZURE_FOUNDRY_API_KEY` to the deployment's key, and the Council member's `model` to the Azure deployment name, not a Cloudflare ID. Requests use `/openai/v1/chat/completions`, Bearer API-key authentication, and `max_completion_tokens` without a fixed temperature. An explicitly pinned dated `AZURE_FOUNDRY_API_VERSION` keeps the legacy `/models/chat/completions` request, `api-key` header and `max_tokens`. Legacy compatibility is transitional, not a guarantee of continued provider support. No credentials are stored in source; redirects are rejected. Check your deployment's model-specific API support before enabling.
