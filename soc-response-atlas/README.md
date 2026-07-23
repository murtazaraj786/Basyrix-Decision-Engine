# SOC Response Atlas — by Basyrix

**Turn MITRE ATT&CK techniques into SOC-ready response guidance.**

A free, static-first MITRE ATT&CK / D3FEND workbench: search or browse the
full 15-tactic Enterprise matrix, open a technique, get real D3FEND
mappings, Microsoft-focused investigation steps, KQL, and a Confluence-ready
runbook export — all served as plain static JSON and Markdown files, no
backend, no database, no auth.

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

- **`/attack`** — the full, real ATT&CK Enterprise matrix: all 15 tactics
  (MITRE split the classic "Defense Evasion" into **Stealth** and
  **Defense Impairment** in a recent ATT&CK update — this matrix reflects
  that, not the older 14-tactic layout), 222 top-level techniques, imported
  directly from MITRE's own STIX data (`scripts/import-mitre.ts`) — not a
  hand-curated subset. Client-side search (MiniSearch) over technique
  ID/name/tactic/tooling. Tiles are colour-coded by real coverage — grey
  (metadata only), amber (D3FEND mapping in progress), purple (full
  recommendation + Confluence export), plus a red ring for high-priority
  techniques — not a mock legend.
- **10 seed recommendation packs**, each with the full section set (D3FEND
  mappings, Microsoft + generic investigation steps, evidence to collect,
  response actions with risk/automation-safe/approval-required flags,
  KQL/SPL/ES|QL, automation-safe vs. approval-required actions, escalation
  criteria, false positive considerations, Confluence export): `T1078` Valid
  Accounts, `T1110` Brute Force, `T1059` Command and Scripting Interpreter,
  `T1566` Phishing, `T1098` Account Manipulation, `T1114` Email Collection,
  `T1685` Disable or Modify Tools, `T1003` OS Credential Dumping, `T1021`
  Remote Services, `T1486` Data Encrypted for Impact. D3FEND mappings in
  every pack are real, verified IDs/names fetched from MITRE's own
  `d3fend.mitre.org` API (`scripts/fetch-d3fend-mapping.ts`) — not invented.
- **`/docs`** — what the static API is, available endpoints, curl examples,
  Confluence export usage, current coverage, and what the paid platform adds
  later.

A real find worth noting: the original seed list used `T1562` "Impair
Defenses", which MITRE has since **revoked** and superseded with `T1685`
"Disable or Modify Tools" under the new Defense Impairment tactic. Caught
by cross-referencing the official STIX bundle rather than assuming a
technique ID stays valid forever — the pack was renamed to match.

Not yet built: any of the "paid platform later" integrations below. Live
sync is a manual re-run of the import scripts, not automatic (see "Matrix +
search" below) — matches the spec's "no live MITRE/D3FEND sync during user
requests" constraint.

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
/api/matrix-enterprise.json         -- full 15-tactic matrix with coverage status per tile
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

To add a new technique: check its current ATT&CK ID and tactic(s) are still
valid (`npx tsx scripts/import-mitre.ts` re-fetches the latest STIX data),
fetch its real D3FEND mappings with `npx tsx scripts/fetch-d3fend-mapping.ts
<id>` and pick 3-4 to fold in as `d3fend_mappings` (with your own authored
`practical_action`/`tooling` — D3FEND's API gives you the real ID/name/
category, not a SOC translation), then drop a new `<TECHNIQUE_ID>.yaml` file
in `content/recommendations/` following the same shape and rebuild. The
build fails closed — a pack missing a required field stops the build rather
than generating a partial/incorrect page.

## Real MITRE data, not invented

Two scripts pull from MITRE's own authoritative sources rather than
hand-written approximations:

- **`scripts/import-mitre.ts`** fetches the official MITRE ATT&CK Enterprise
  STIX bundle (`mitre-attack/attack-stix-data` on GitHub), filters to
  top-level techniques only (no sub-techniques, no revoked/deprecated ones),
  and writes `content/attack/enterprise-attack.json` — the exact tactic
  order and names as published at attack.mitre.org/tactics/enterprise/.
  Re-run it (`npx tsx scripts/import-mitre.ts`) to refresh; it fetches live
  by default, or set `MITRE_STIX_PATH` to a local cached copy.
- **`scripts/fetch-d3fend-mapping.ts <technique id>`** queries
  `d3fend.mitre.org`'s own API (the same data backing its
  `/offensive-technique/attack/<id>/` pages) for real D3FEND
  countermeasure techniques mapped to a given ATT&CK technique, deduped and
  printed for review — a human still picks which ones go in a pack and
  writes the SOC-facing `practical_action`/`tooling`, since that translation
  layer is Basyrix's own content, not something either API provides.

Neither script runs automatically during `npm run build` — both are meant
to be run occasionally by a maintainer, with their output committed, so the
Cloudflare Pages deploy never depends on live network access to MITRE's
sites.

## Matrix + search

`scripts/build-static-api.ts` cross-references every technique in
`content/attack/enterprise-attack.json` (the real, full import) against
which ones have a recommendation pack, and generates:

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

- Sub-techniques (e.g. `T1078.004` Cloud Accounts) aren't broken out as
  their own matrix tiles or recommendation packs yet — only the 222
  top-level techniques.
- Automatic re-sync — the import scripts are run manually by a maintainer
  and their output committed; there's no scheduled job re-fetching MITRE's
  data (deliberately, per the "no live MITRE/D3FEND sync during user
  requests" constraint).
- Polished landing page copy beyond the current functional version, deeper
  Basyrix upgrade CTAs beyond the Confluence one on the technique page —
  Phase 4 polish.
- Everything in "Future Cloudflare-native paid architecture" below (D1, KV,
  R2, Queues, Worker API, API keys, Confluence push, Sentinel/Defender/Torq/
  ServiceNow integrations) — explicitly paid-platform-later, not MVP scope.
