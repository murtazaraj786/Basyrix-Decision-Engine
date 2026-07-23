# SOC Response Atlas — by Basyrix

**Turn MITRE ATT&CK techniques into SOC-ready response guidance.**

A free, static-first MITRE ATT&CK / D3FEND workbench: search or browse the
full 14-tactic matrix, open a technique, get D3FEND mappings, Microsoft-focused
investigation steps, KQL, and a Confluence-ready runbook export — all served
as plain static JSON and Markdown files, no backend, no database, no auth.

This is a separate product from the rest of `Basyrix-Decision-Engine`
(the Fabric DSL engines, Council, Automations) — deliberately static and
free-tier-friendly rather than another Cloudflare Worker + D1 service. It
lives in this repo as its own top-level folder and deploys as its own
Cloudflare Pages project.

## Status: Phase 1–3 (full matrix + 10 seed packs)

The core loop is built and proven end-to-end:

```text
ATT&CK technique → D3FEND mapping → SOC recommendation → KQL → Confluence Markdown → static API response
```

- **`/attack`** — the full ATT&CK Enterprise matrix, all 14 tactics
  (Reconnaissance through Impact), ~104 curated top-level techniques, with
  client-side search (MiniSearch) over technique ID/name/tactic/tooling.
  Tiles are colour-coded by real coverage — grey (metadata only), amber
  (D3FEND mapping in progress), purple (full recommendation + Confluence
  export), plus a red ring for high-priority techniques — not a mock legend.
- **10 seed recommendation packs**, each with the full section set (D3FEND
  mappings, Microsoft + generic investigation steps, evidence to collect,
  response actions with risk/automation-safe/approval-required flags,
  KQL/SPL/ES|QL, automation-safe vs. approval-required actions, escalation
  criteria, false positive considerations, Confluence export): `T1078` Valid
  Accounts, `T1110` Brute Force, `T1059` Command and Scripting Interpreter,
  `T1566` Phishing, `T1098` Account Manipulation, `T1114` Email Collection,
  `T1562` Impair Defenses, `T1003` OS Credential Dumping, `T1021` Remote
  Services, `T1486` Data Encrypted for Impact.
- **`/docs`** — what the static API is, available endpoints, curl examples,
  Confluence export usage, current coverage, and what the paid platform adds
  later.

Not yet built: real MITRE/D3FEND live sync (the matrix and D3FEND mappings
are a curated static dataset, not a full catalog import — see
`content/attack/enterprise-attack-lite.json`'s own note), and any of the
"paid platform later" integrations below.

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
/api/index.json                     -- every technique with a recommendation pack
/api/matrix-enterprise.json         -- full 14-tactic matrix with coverage status per tile
/api/search-index.json              -- flattened technique list powering client-side search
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
generating a partial/incorrect page. If the technique isn't already in
`content/attack/enterprise-attack-lite.json`, add it there too so it appears
on the matrix — a pack with no matrix entry still generates static API files,
it just won't have a tile to link from.

## Matrix + search

`scripts/build-static-api.ts` cross-references every technique in
`content/attack/enterprise-attack-lite.json` (14 tactics, real MITRE
technique IDs/names, curated static subset) against which ones have a
recommendation pack, and generates:

- `public/api/matrix-enterprise.json` — one entry per tactic, each with its
  techniques' real coverage status (`grey`/`amber`/`purple`) and priority
  flag, consumed server-side by `/attack`'s Astro page at build time.
- `public/api/search-index.json` — one entry per unique technique (deduped
  across the tactics it spans), with tactics, platforms, D3FEND names, and
  tooling folded into `keywords`, consumed client-side by `/attack`'s search
  box via MiniSearch.

A technique with no pack still shows on the matrix (grey, ATT&CK metadata
only) rather than being hidden — the matrix is meant to be honest about
what's covered so far, not just show the finished parts.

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

- Live MITRE ATT&CK/D3FEND catalog sync — `enterprise-attack-lite.json` is a
  curated static subset (~104 top-level techniques across 14 tactics), not
  a full generated-from-source import. A real `scripts/import-mitre.ts`
  against the official STIX data is future work.
- Polished landing page copy beyond the current functional version, deeper
  Basyrix upgrade CTAs beyond the Confluence one on the technique page —
  Phase 4 polish.
- Everything in "Future Cloudflare-native paid architecture" below (D1, KV,
  R2, Queues, Worker API, API keys, Confluence push, Sentinel/Defender/Torq/
  ServiceNow integrations) — explicitly paid-platform-later, not MVP scope.
