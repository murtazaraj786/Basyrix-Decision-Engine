# Copilot instructions — Basyrix Decision Engine

Read `memory.md` at the repo root first — it is the canonical, up-to-date
source of truth for this project's architecture, conventions, and open work.
This file is a condensed pointer to it, not a replacement.

## What this is

A governed Decision Engine product: five **independent** Cloudflare Workers
(SecOps, DataOps, GovernanceOps, AI Ops, FinOps), each with its own DSL
compiler, D1 audit database, and deployment target — no shared runtime, no
shared audit database. `src/engine.ts` is deliberately duplicated verbatim
across all five (`services/*-api/src/engine.ts`); when you change engine
behavior, make the same change in all five and keep their test files in sync.

## The DSL (Fabric)

Every workflow compiles to: `trigger -> [reason]* -> gate -> [loop|condition]*
-> action -> audit`. Non-negotiable, enforced at compile time, not by
convention:
- Every `action` needs a `gate` in its dependency chain (`requires_gate`).
- Every `reason` node must emit `rationale`.
- Every path terminates in `audit`.
- Policies fail closed on unresolved fields — never silently pass.
- `loop` and `condition` bodies are gated **once**, upstream — never
  re-authorized per iteration or per branch.
- `condition` fails closed to its `false` branch (not a run-halt) on an
  unresolved/type-incompatible comparison — different from `loop`'s hard
  fail-closed halt, because a condition is control flow, not an
  authorization decision.

Full schema and worked examples: `spec/02-workflow-dsl.md`.

## Conventions

- **Test-first.** New engine behavior gets a failing test before the fix.
  Plain Vitest + a hand-rolled in-memory fake D1 (`test/fake-d1.ts`), not the
  Workers test pool.
- Don't add abstractions, comments, or fallbacks beyond what's asked.
- Never guess at Cloudflare Pages/Workers behavior — verify live with curl
  after deploying; several "should work per docs" assumptions (static-first
  serving, `context.next()` status codes) turned out to be wrong in practice
  in this project's history.

## Deployment topology

- `app/` and `appv0/` are Cloudflare Pages sites. Each has its own
  `wrangler.toml` (service binding to `basyrix-secops-api`) and a catch-all
  `functions/[[path]].ts` that proxies an **explicit allowlist** of API path
  prefixes to that Worker; everything else falls through to `context.next()`
  for static/SPA-fallback handling. Do not rely on status-code sniffing for
  this routing — Cloudflare Pages returns 200 + `index.html` for unmatched
  paths by default, not a clean 404.
- `.github/workflows/deploy-cloudflare.yml` deploys the two Pages sites.
  `.github/workflows/deploy-workers.yml` deploys the five engine Workers.
  Both trigger on push to `main` or `claude/basyrix-platform-dev-bt0kmz`.
- Only `basyrix-secops-api` is proxied to from either frontend today — the
  other four engines are deployed but not reachable from any UI yet.

## Before you consider something "done"

Curl the live URL. A green test suite does not prove a Cloudflare Pages
Function or a Worker deploy actually works in production — this repo's
history has multiple examples of code that passed every test locally and
still 404'd or silently misrouted once deployed, until checked live.
