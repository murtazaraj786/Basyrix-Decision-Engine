# SOC Response Atlas — by Basyrix

**Turn MITRE ATT&CK techniques into SOC-ready response guidance.**

A free, static-first MITRE ATT&CK / D3FEND workbench: search (soon) or open a
technique, get D3FEND mappings, Microsoft-focused investigation steps, KQL,
and a Confluence-ready runbook export — all served as plain static JSON and
Markdown files, no backend, no database, no auth.

This is a separate product from the rest of `Basyrix-Decision-Engine`
(the Fabric DSL engines, Council, Automations) — deliberately static and
free-tier-friendly rather than another Cloudflare Worker + D1 service. It
lives in this repo as its own top-level folder and deploys as its own
Cloudflare Pages project.

## Status: Phase 1 (T1078 end-to-end)

One recommendation pack (`T1078 — Valid Accounts`) built fully through the
pipeline, proving the core loop:

```text
ATT&CK technique → D3FEND mapping → SOC recommendation → KQL → Confluence Markdown → static API response
```

Not yet built (see the product spec this was built from, and `docs/roadmap.md`
if/when that's added): the `/attack` matrix page, client-side search, the
`/docs` page, and the remaining nine seed packs. Deliberately scoped out of
this pass — see "Suggested build order" in the original spec (Phase 2–5).

## Why static, why not D1/Workers

Basyrix has no budget for paid Cloudflare usage on this project. The MVP
architecture is:

- Cloudflare Pages for hosting (static output, `astro build`)
- YAML as the source of truth for recommendation packs (`content/recommendations/*.yaml`)
- A build-time script (`scripts/build-static-api.ts`) that validates each pack
  with Zod and generates static JSON + Markdown into `public/api/`
- No D1, no KV, no R2, no Queues, no Durable Objects, no Worker API, no auth

The frontend consumes the exact same static JSON files an external caller
would `curl` — the API is static files, not a cosmetic layer on top of a
database.

## Static API

```text
/api/index.json
/api/techniques/T1078.json
/api/recommendations/T1078.json
/api/d3fend/T1078.json
/api/mappings/T1078.json
/api/confluence/T1078.md
```

```bash
curl https://atlas.basyrix.com/api/recommendations/T1078.json
curl https://atlas.basyrix.com/api/confluence/T1078.md
```

## Recommendation pack format

Each technique is one YAML file under `content/recommendations/`, validated
against `schemas/recommendation-pack.ts` (Zod). See `content/recommendations/T1078.yaml`
for the full worked example — summary, D3FEND mappings, investigation steps
(Microsoft + generic), evidence to collect, response actions (risk /
automation-safe / approval-required), KQL/SPL/ES|QL queries, escalation
criteria, false positive considerations, and Confluence export metadata.

To add a new technique: drop a new `<TECHNIQUE_ID>.yaml` file in
`content/recommendations/` following the same shape, then rebuild. The build
fails closed — a pack missing a required field stops the build rather than
generating a partial/incorrect page.

## Local development

```bash
cd soc-response-atlas
npm install
npm run dev      # builds the static API, then starts astro dev
```

```bash
npm run build     # builds the static API, then astro build -> dist/
npm run typecheck # astro check
```

To exercise the build without the dev server:

```bash
npm run build:api   # regenerates public/api/* from content/recommendations/*.yaml
npx astro build     # dist/ now contains the fully static site
npx http-server dist -p 4321
curl http://localhost:4321/api/recommendations/T1078.json
```

## Deploying to Cloudflare Pages

This is a plain static site — no Worker, no service binding, no D1.

Deployed automatically by `.github/workflows/deploy-cloudflare.yml` (job
`deploy-soc-response-atlas`) on every push to `main` or
`claude/basyrix-platform-dev-bt0kmz` that touches `soc-response-atlas/**`: it
runs `npm ci && npm run build`, creates the `soc-response-atlas` Pages
project if it doesn't exist yet, then `wrangler pages deploy dist`. Uses the
same `CLOUDFLARE_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID` repo secrets as the other
three Pages projects in this repo — no new secrets needed.

To deploy manually instead:

```bash
npm run build
npx wrangler pages deploy dist --project-name=soc-response-atlas
```

## What's intentionally not here yet

Per the product spec's own phasing (build T1078 end-to-end before anything
else) and the "no paid infrastructure for MVP" constraint:

- `/attack` matrix page and client-side search (MiniSearch/Fuse.js) — Phase 2
- The other nine seed packs (T1110, T1059, T1566, T1098, T1114, T1562, T1003,
  T1021, T1486) — Phase 3
- `/docs` page, polished landing copy beyond the current minimal version,
  Basyrix upgrade CTAs beyond the single Confluence one on the technique
  page — Phase 4
- Everything in "Future Cloudflare-native paid architecture" (D1, KV, R2,
  Queues, Worker API, API keys, Confluence push, Sentinel/Defender/Torq/
  ServiceNow integrations) — explicitly paid-platform-later, not MVP scope.
