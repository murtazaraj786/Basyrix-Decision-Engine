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
  -> governance.council.auto_publish_v1 gates whether the synthesis is
     authorized to be treated as auto-approved (consensus_score >= 0.7),
     fail-closed on an unresolved/incomparable score
  -> the full record (every response, every ranking, the synthesis, the
     gate decision) is audited to D1 (basyrix-council-audit)
```

Every stage requires a non-empty `rationale` — a member's or the
chairman's response that doesn't parse as `{answer, rationale}` (or
`{ranked_labels, rationale}`, or `{final_answer, rationale}`) is recorded as
**errored**, not silently dropped or treated as a valid abstention. This
mirrors the Fabric DSL's "no silent LLM decisions" invariant exactly, applied
to a different execution shape.

## Where this deliberately diverges from the two reference projects

| | llm-council | tutti | Basyrix Council |
|---|---|---|---|
| Consensus signal | none — the chairman just decides | n/a | computed from real ranking agreement, distinct from the chairman's own text |
| Authorization before consequence | none — chairman's answer is the answer | approvals exist but are workflow-level, not deliberation-level | a real fail-closed policy gate (`governance.council.auto_publish_v1`) sits between synthesis and "this is authorized to act on" |
| Audit trail | local JSON file per conversation | n/a | D1-backed deliberation record — every response, ranking, and synthesis, queryable by session id |
| Model access | OpenRouter only | n/a | `workers_ai` / `self_hosted` / `azure_foundry` / `openrouter` — same 4-provider abstraction as the other 5 engines, plus `openrouter` specifically to match llm-council's cross-vendor flexibility |
| Task planning | n/a | single model breaks a goal into tasks | the council (deliberation, not one model) breaks a goal into tasks |
| Runtime | local FastAPI + React, one process | Go daemon + TypeScript apps, local-first | a Cloudflare Worker, same deployment shape as the other 5 engines |
| Collaboration surface | none (Q&A only) | full GUI, app ecosystem, real-time multi-device | backend data model + API only — no GUI, no real-time push (see Not yet implemented) |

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

## Testing

TDD throughout, plain Vitest + a service-specific `test/fake-d1.ts` (two
tables: `council_sessions` append-only, `workspaces` mutable) — same
conventions as the other five engines, scoped to this service's own schema.
48 tests across `policy.test.ts`, `reasoners.test.ts`, `council.test.ts`,
`workspace.test.ts`, and `index.test.ts` (HTTP layer via `app.request()`).

## Roadmap (not yet built)

- Live-verified multi-vendor deliberation via `openrouter` in production
  (implemented and tested in mock mode only so far).
- Any frontend — no canvas, no chat UI, no proxy from `app/`/`appv0/` yet.
- Tutti's fuller surface: app ecosystem, real-time push, multi-device/
  multi-user tier.
- A richer consensus metric than top-pick agreement.
- Wiring a council deliberation as a `reason`-equivalent *inside* a Fabric DSL
  workflow in one of the other five engines (e.g. a SecOps triage step that
  deliberates instead of asking one model) — architecturally straightforward
  given Council is just another Worker other Workers can dispatch to
  (matching the existing cross-engine dispatch pattern in
  `spec/02-workflow-dsl.md`), but not implemented.
