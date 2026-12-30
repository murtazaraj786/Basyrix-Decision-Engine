# Basyrix Council — design reference

Implemented in `services/council-api/`. Added 2026-07-22 as the sixth
product engine in the Decision Engine suite, combining two reference
projects' patterns into one governed service:

- [karpathy/llm-council](https://github.com/karpathy/llm-council) — multi-model
  deliberation: independent responses → anonymous peer ranking → chairman
  synthesis.
- [tutti-os/tutti](https://github.com/tutti-os/tutti) — a shared workspace
  where multiple participants (human or agent) collaborate on tasks with
  shared context instead of each holding their own copy of the state.

This document is the design reference — read `services/council-api/README.md`
first for the API surface and local dev; this is the "why," not the "how to
run it."

## Why these two ideas belong together

llm-council answers *one question, well, once*. Tutti coordinates *ongoing
work across multiple agents*. Basyrix Council treats deliberation as the
reasoning primitive a shared workspace can call whenever a task needs a
judgment call, not just at the start: `POST /workspaces/:id/decompose` runs
a full council deliberation to break a goal into tasks — the same mechanism
`POST /council/deliberate` uses to answer a standalone question. One
primitive (`runCouncil`), two entry points.

## Architecture

```text
query
  -> every member answers independently (rationale required, same as
     every Basyrix reason node)
  -> answers are anonymized (labels, not member ids) and every member
     ranks them
  -> consensus_score is computed from actual ranking agreement
     (fraction of members whose top pick matches the mode top pick) —
     never an LLM's self-reported confidence
  -> a distinct chairman role synthesizes a final answer + rationale
     from every response and ranking
  -> every member independently re-verifies the chairman's synthesis
     against the original responses (fact-check pass, not a rubber stamp);
     verification_score is computed from actual verdicts the same way
     consensus_score is — never self-reported
  -> governance.council.auto_publish_v1 gates whether the synthesis is
     authorized to be treated as auto-approved (consensus_score >= 0.7
     AND verification_score >= 0.7), fail-closed on either being
     unresolved/incomparable
  -> the full record (every response, ranking, the synthesis, every
     verification, the gate decision) is audited to D1
     (basyrix-council-audit)
```

Every stage requires a non-empty `rationale` — a member's or the
chairman's response that doesn't parse as `{answer, rationale}` (or
`{ranked_labels, rationale}`, or `{final_answer, rationale}`, or
`{verified, issues, rationale}`) is recorded as **errored**, not silently
dropped or treated as a valid abstention (a malformed verification counts
as `verified: false`, dragging the score down rather than being excluded
from it). This mirrors the Fabric DSL's "no silent LLM decisions" invariant
exactly, applied to a different execution shape.

## Where this deliberately diverges from the two reference projects

| | llm-council | tutti | Basyrix Council |
|---|---|---|---|
| Consensus signal | none — the chairman just decides | n/a | computed from real ranking agreement, distinct from the chairman's own text |
| Authorization before consequence | none — chairman's answer is the answer | approvals exist but are workflow-level, not deliberation-level | a real fail-closed policy gate (`governance.council.auto_publish_v1`) sits between synthesis and "this is authorized to act on" |
| Audit trail | local JSON file per conversation | n/a | D1-backed deliberation record — every response, ranking, and synthesis, queryable by session id |
| Model access | OpenRouter only | n/a | 6 providers — native `anthropic` and `openai`, plus `workers_ai` / `self_hosted` / `azure_foundry` / `openrouter` (for whichever model isn't worth a dedicated integration) — and a key can be supplied per-request (BYOK), not just via this deployment's own `wrangler secret` |
| Verification | none — the chairman's synthesis is trusted as-is | n/a | a mandatory 4th stage: every member independently fact-checks the synthesis against the original responses before anything is eligible to be marked authorized |
| Task planning | n/a | single model breaks a goal into tasks | the council (deliberation, not one model) breaks a goal into tasks |
| Runtime | local FastAPI + React, one process | Go daemon + TypeScript apps, local-first | a Cloudflare Worker, same deployment shape as the other 5 engines |
| Collaboration surface | none (Q&A only) | full GUI, app ecosystem, real-time multi-device | `app/council.html` — one shared "main" workspace everyone lands in by default, plus deliberation; no real-time push yet (see Not yet implemented) |

## Why this isn't `engine.ts` again

The other five engines (SecOps, DataOps, GovernanceOps, AI Ops, FinOps) all
duplicate the same Fabric DSL engine — `trigger → reason → gate → action →
audit`, with `loop`/`condition`/`stages` as control flow. Council's execution
model (fan out → anonymize → rank → synthesize → gate) doesn't fit that
shape and doesn't need to: there's no `action` connector dispatching to a
third-party system, no branching, no iteration over a resolved array. Rather
than distort the Fabric DSL to cover a shape it wasn't designed for, or
distort deliberation into DSL nodes it doesn't need, Council is its own
purpose-built pipeline. What *is* carried over, in spirit — a fail-closed
policy evaluator, ported (not imported — no shared package, per the existing
convention) into `services/council-api/src/policy.ts` — is the one piece of
the philosophy that generalizes: **an unresolved or incomparable condition
denies, it never silently passes.**

## Consensus score, precisely

For a deliberation with `n` valid (non-errored) rankings, let each ranking's
top pick be the first label in `ranked_labels`. Let `mode_count` be the
highest number of rankings that share the same top pick.

```text
consensus_score = mode_count / n        (0 when n = 0 — absence of signal
                                          is not treated as consensus)
```

This is a simple agreement metric, not a statistically rigorous one (no
weighting by full rank correlation, no handling of ties beyond "first mode
found"). It's deliberately simple so it's auditable by inspection — anyone
reading a deliberation record can recompute it by hand from the rankings
alone. Refining it (e.g. full Kendall tau / Spearman correlation across the
whole ranking, not just the top pick) is open roadmap work, not a
correctness gap in what's shipped.

## The shared workspace

`GET /workspaces/main` is get-or-create on a well-known id (`"main"`,
not a random UUID) — anyone hitting it lands in the same workspace with no
out-of-band coordination, which is the point: "one workspace where we can
all collaborate," not one private workspace per browser tab. Regular
`POST /workspaces` (random id) still exists for anyone who wants an isolated
scratch workspace instead.

## Workers AI response envelopes

Historical envelope examples below include models that Cloudflare retired in November 2026; they are not supported model recommendations. The live catalogue and defaults are in `services/council-api/src/models.ts` and `src/data.ts`; retired selections require explicit review in Connection setup.

A council mixes models on purpose, and on Workers AI *the model decides
which response envelope you get* — the caller has no say. There are two,
and both are current:

| Envelope | Shape | Models (verified live 2026-08-15) |
|---|---|---|
| Native Workers AI | `{ response: "..." }` | `llama-3.1-8b-instruct-fp8`, `deepseek-r1-distill-qwen-32b` |
| OpenAI chat completion | `{ choices: [{ message: { content } }] }`, **no `response` key** | `nemotron-3-120b-a12b`, `gemma-4-26b-a4b-it`, `glm-4.7-flash`, `kimi-k2.6`, `glm-5.2`, `gpt-oss-*` |
| Both | `response` holding the *parsed object*, alongside `choices` | `llama-3.3-70b-instruct-fp8-fast`, `llama-4-scout-17b-16e-instruct`, `qwen3-30b-a3b-fp8` |

`extractWorkersAiText()` in `reasoners.ts` reads all three. Reading only
`response` — which is what shipped originally, when every model in use was
an older one — is why the 2026-08-11 default council (Nemotron 3 + Gemma 4
+ Llama 3.3, chaired by Nemotron 3) returned HTTP 500 on every
deliberation: two of the three members and the chairman answered in the
OpenAI envelope, so extraction threw before a single token reached the
parse. The model ids were all valid; nothing about the catalogue was wrong.

Reasoning models (Nemotron 3, Gemma 4, GLM, Qwen3, DeepSeek R1) put their
chain-of-thought in a sibling `message.reasoning` field. Only `content` is
read — the two concatenated would be prose wrapped around the JSON every
stage requires.

**When adding a model to the Settings catalogue**, check the envelope, not
just that the id resolves: `curl .../ai/run/<model> -d '{"messages":[...]}'`
and look at which keys come back.

## How a member failure degrades

A member can fail two ways, and both are recorded rather than fatal:

- **the provider call errors** (model unreachable, no text in the
  envelope) → `ReasonerError`, recorded on that member as
  `provider call failed: …`;
- **the model answers off-contract** (prose instead of the stage's JSON) →
  recorded as `did not parse …`.

They stay distinguishable in the audited record because they are different
operational problems. Until 2026-08-15 only the second was handled: each
stage awaited its provider call *outside* its own `try`, so a
`ReasonerError` propagated out of `runCouncil`, past index.ts's
`CouncilError` handler, and reached the caller as an opaque 500 — a
two-of-three model incompatibility presenting as a total outage instead of
a degraded council. The chairman is the exception with nowhere to degrade
to: there is only one, so an unreachable chairman is a fail-closed 422
naming the provider error, not a 500.

## Bring-your-own-key (BYOK)

`POST /council/deliberate` and `POST /workspaces/:id/decompose` both accept
an optional `api_keys: { anthropic, openai, openrouter }` field. When
present, it overlays onto this deployment's own env for that call only —
`withApiKeyOverrides()` in `index.ts` builds a shallow-merged env object
that `runCouncil`/`decomposeGoal` never distinguish from a real `wrangler
secret`. Nothing from `api_keys` is ever written to D1 or logged; only the
resulting `DeliberationRecord` (members/responses/rankings/synthesis/
verifications) persists. `app/council.html`'s Settings panel is the
reference client: it stores keys in the browser's `localStorage` only and
sends them with each request — this is how someone brings their own Claude
or OpenAI key without an admin having to run `wrangler secret put` on the
shared deployment.

## Testing

TDD throughout, plain Vitest + a service-specific `test/fake-d1.ts` (two
tables: `council_sessions` append-only, `workspaces` mutable) — same
conventions as the other five engines, scoped to this service's own schema.
`policy.test.ts`, `reasoners.test.ts`, `council.test.ts`, `workspace.test.ts`,
and `index.test.ts` (HTTP layer via `app.request()`) — 97 tests as of the
Workers AI envelope fix (2026-08-15), up from 64 at the
verification-stage/BYOK/shared-workspace addition and 48 originally.

The envelope fix added the first tests that put `resolveMode` into **live**
mode with a stubbed `AI` binding. Everything before it ran in mock mode,
where `getMemberText` can never throw — which is precisely why a whole
class of provider-level failure was invisible to a green suite.

## Frontend

`app/council.html` — vanilla JS, no build step, same pattern as
`app/index.html`/`app/automation.html`. Left column is the shared
workspace (tasks, context, add-your-own-note/task); center is the
deliberation composer ("Ask the Council" for a standalone question,
"Turn into tasks" to run `decomposeGoal` and land tasks straight in the
shared workspace) plus the full result trace (responses, rankings,
synthesis, verification, consensus/verification score gauges, gate
decision); right column is council composition (add/remove members, pick
each one's provider + model, pick the chairman) and the Settings modal for
BYOK keys. Wired to the live `basyrix-council-api` Worker via
`app/functions/[[path]].ts` (a second service binding, `COUNCIL_API`,
alongside the existing `SECOPS_API` one) — `/council/*` and `/workspaces/*`
route to it, same same-origin/no-CORS proxy pattern the other two pages
already use for `secops-api`. Playwright smoke tests in
`app/test/council.spec.ts`.

## Roadmap (not yet built)

- Live-verified deliberation against a real *third-party* account
  (Anthropic/OpenAI/OpenRouter) — those four providers are still exercised
  only against mocked HTTP responses. The `workers_ai` provider *has* now
  been run live in production (2026-08-15), which is what surfaced the
  envelope problem described under "Workers AI response envelopes" below.
- Tutti's fuller surface: app ecosystem, real-time push, multi-device/
  multi-user presence (the shared workspace exists; live collaboration
  while multiple people have it open at once does not — every client polls
  on its own action, there's no push/websocket layer).
- A richer consensus/verification metric than top-pick agreement /
  verified-fraction.
- Wiring a council deliberation as a `reason`-equivalent *inside* a Fabric DSL
  workflow in one of the other five engines (e.g. a SecOps triage step that
  deliberates instead of asking one model) — architecturally straightforward
  given Council is just another Worker other Workers can dispatch to
  (matching the existing cross-engine dispatch pattern in
  `spec/02-workflow-dsl.md`), but not implemented.
