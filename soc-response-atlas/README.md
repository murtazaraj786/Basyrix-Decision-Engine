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

## Status: full-coverage matrix, two-tier recommendation depth

The core loop is built and proven end-to-end, for every technique:

```text
ATT&CK technique → D3FEND mapping → SOC recommendation → KQL → Confluence Markdown → static API response
```

- **`/attack`** — the full, real ATT&CK Enterprise matrix: all 15 tactics
  (MITRE split the classic "Defense Evasion" into **Stealth** and
  **Defense Impairment** in a recent ATT&CK update — this matrix reflects
  that, not the older 14-tactic layout), 222 top-level techniques, imported
  directly from MITRE's own STIX data (`scripts/import-mitre.ts`) — not a
  hand-curated subset. Client-side search (MiniSearch) over technique
  ID/name/tactic/tooling.
- **Every technique has a recommendation pack** — zero grey tiles. Tiles are
  colour-coded by real, honest depth, not a mock legend:
  - **Purple (76 tiles / 66 techniques)** — real, hand-or-documented-quality
    guidance: the original 10 flagship packs (`T1078`, `T1110`, `T1059`,
    `T1566`, `T1098`, `T1114`, `T1685`, `T1003`, `T1021`, `T1486`) plus 56
    more promoted from amber by `scripts/enrich-packs-with-baseline-docs.ts`,
    which found a matching fully-documented rule (real investigation steps
    and/or response actions, not templated) for them in a private baseline
    detection-rules library and used it. `status: complete` in the YAML
    either way — the site doesn't distinguish "the 10 I wrote by hand" from
    "the 56 a real documented rule matched", because there's no meaningful
    difference to a reader.
  - **Amber (178 tiles / 156 techniques)** — generated packs
    (`scripts/generate-draft-packs.ts`): real MITRE description as the
    summary, real D3FEND mapping(s), but `investigation_steps`/
    `escalation_criteria`/`false_positive_considerations` are still
    templated — `status: draft` says so explicitly. Most of these packs'
    KQL is real anyway (see "Real detection content" below) — detection
    content isn't gated behind the purple/amber split, it just doesn't
    exist for every technique yet.
  - Plus a red ring for high-priority techniques.
- **`/coverage`** — paste the tables (Sentinel), indexes and data models (Splunk) or data streams
  (Elastic) your SIEM ingests; Atlas checks every detection query it has against them and shows
  which can fire, which cannot (they would validate, run clean and return zero rows forever), and
  which single data source brings back the most techniques. Browser-only; exports an ATT&CK
  Navigator layer. See `DETECTION-ENGINE.md` "Coverage".
- **`/detections`** — one tested spec compiled to Sentinel, Splunk, Elastic and Sigma. See
  `DETECTION-ENGINE.md`.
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
requests" constraint. Bringing an amber-tier pack up to flagship depth is a
per-technique editorial task, not a script -- see "Recommendation pack
format" below.

## Why static, why not D1/Workers

The technique data is content, not application state, so it is rendered once at
build time and served as files. The architecture is:

- Cloudflare Workers Assets for hosting (static output from `site/build.ts`, no framework)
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
/api/coverage.json                  -- every detection query per SIEM and the data sources it needs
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

Three scripts pull from MITRE's own authoritative sources rather than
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
  layer is Basyrix's own content, not something either API provides. This is
  the tool behind the 10 flagship packs.
- **`scripts/generate-draft-packs.ts`** does the same D3FEND lookup but
  automatically, for every technique that doesn't have a pack yet: picks up
  to 4 D3FEND mappings across distinct categories (Detect/Harden/Evict/
  Isolate/Restore/Deceive/Model), derives `practical_action` from a
  category-based template plus the real D3FEND name, uses the technique's
  real MITRE description as the `summary`, and fills the rest of the schema
  with honestly generic operational content. Every pack it writes gets
  `status: draft`. Re-run it any time new ATT&CK techniques appear and you
  want baseline (amber-tier) coverage before someone writes the flagship
  version.

None of the three scripts run automatically during `npm run build` — all
are meant to be run occasionally by a maintainer, with their output
committed, so the Cloudflare Pages deploy never depends on live network
access to MITRE's sites.

## Real detection content, not placeholder KQL

Every pack's `queries.kql`/`queries.esql` comes from an actual, technique-
mapped detection rule, not a hand-waved starting point. Three more scripts,
run once locally against two local clones (not committed -- see below):

- **`scripts/import-sentinel-kql.ts`** walks a local clone of a mirror of
  Microsoft's official Azure-Sentinel Detections plus the community
  `reprise99/Sentinel-Queries` repo (both YAML, `relevantTechniques` field).
  Writes `content/sentinel/rules-by-technique.json` (gitignored -- see
  below). `SENTINEL_REPO_PATH=<clone path> npx tsx scripts/import-sentinel-kql.ts`.
- **`scripts/import-elastic-rules.ts`** does the same against a local clone
  of the public `elastic/detection-rules` repo (TOML rules, MITRE mapping
  via `[[rule.threat.technique]]`), writing
  `content/sentinel/elastic-rules-by-technique.json`. Elastic's rules use
  EQL, ES|QL, or Kuery/Lucene depending on the rule -- each query keeps an
  honest `(EQL)`/`(ESQL)` language tag rather than being relabeled as ES|QL
  across the board. `ELASTIC_RULES_PATH=<clone path> npx tsx scripts/import-elastic-rules.ts`.
- **`scripts/enrich-packs-with-sentinel-kql.ts`** reads both derived JSON
  files and, for every pack, replaces the placeholder `queries.kql`/
  `queries.esql` with up to 3 real Sentinel rules and 2 real Elastic rules
  (each with a `(Source: ...)` attribution and, where the match came via a
  sub-technique, a note saying so), appends one concrete "Real detection
  reference" line to `investigation_steps.generic`, and -- for the 212
  draft-tier packs only -- adjusts `priority` from the matched rules'
  real severity. Uses `YAML.parseDocument()` + targeted node mutation
  rather than a full parse-and-restringify, so untouched fields (including
  the flagship packs' hand-formatted prose) keep their original formatting.

Current coverage: 153 packs got real Sentinel/KQL content, 161 got real
Elastic content, 38 had no match in either source and kept the original
generic placeholder KQL (visible via a plain `queries.kql` entry with no
`(Source: ...)` attribution in its description -- that absence is itself
the honest signal).

## Real investigation steps and response actions, not just KQL

Detection content only solves half of "sparse" -- a pack also needs real
investigation guidance and response actions, not templated filler. Two more
scripts pull from a private, fully-documented companion library (the prose
write-up behind the same `GEN-*` rule IDs already used for KQL above):

- **`scripts/import-baseline-docs.ts`** walks a local clone of the private
  `murtazaraj786/baseline-detection-rules` repo -- Markdown write-ups per
  rule with a metadata table (rule ID, MITRE technique, severity, P1/P2/P3
  priority), a description, a phased investigation guide, a checklist-style
  response actions section (grouped Immediate/Within-1-Hour/Recovery), a
  false-positives table, and more. Two heading vocabularies exist in the
  source (~83 files use plain `## Investigation Guide`/`## Response Actions`
  headings, ~15 use a Roman-numeral template like `## VII. Containment &
  Mitigation`) -- both are normalized through the same synonym map. Writes
  `content/sentinel/baseline-docs-by-technique.json` (gitignored, same as
  the Sentinel/Elastic caches). `BASELINE_DOCS_PATH=<clone path> npx tsx scripts/import-baseline-docs.ts`.
- **`scripts/enrich-packs-with-baseline-docs.ts`** reads that derived JSON
  and, for every technique with a match, replaces
  `investigation_steps.microsoft` and `response_actions` with the real
  documented ones (risk/automation-safe/approval-required inferred from
  each action's own wording -- destructive verbs like isolate/disable/
  revoke get `approval_required: true`, passive ones like review/notify/
  document get `automation_safe: true`), and `false_positive_considerations`/
  `evidence_to_collect`/`escalation_criteria` where those sections parsed.
  Critically: **a draft-tier pack that gets real investigation steps or
  response actions from this source is promoted to `status: complete`** --
  amber becomes purple on the matrix, because at that point the pack has
  genuinely documented guidance, not templated filler, regardless of
  whether Claude or a real SOC analyst wrote the words.

Current coverage: 65 techniques matched a documented rule; 56 of those were
previously `draft` and are now `complete` (the other ~9 overlap with the
original flagship 10, which were already `complete`). 28 packs got real
Microsoft-specific investigation steps, 66 got real response actions, 25
got real false-positive scenarios -- these numbers are lower than the KQL
coverage above because far fewer techniques have a *fully documented*
rule than have *just a detection rule*, which is exactly why this is a
separate, additive enrichment pass rather than a replacement for the KQL one.

`content/sentinel/*.json` and all three source repo clones are **not**
committed here: they're multi-hundred-MB/private-repo-derived intermediates,
fully regeneratable by re-running the scripts above, and their value
is already folded into `content/recommendations/*.yaml` where it belongs.

## Matrix + search

`scripts/build-static-api.ts` cross-references every technique in
`content/attack/enterprise-attack.json` (the real, full import) against
which ones have a recommendation pack, and generates:

- `public/api/matrix-enterprise.json` — one entry per tactic, each with its
  techniques' real coverage status (`grey`/`amber`/`purple`) and priority
  flag, consumed at build time by `site/pages/matrix.ts`.
- `public/api/search-index.json` — one entry per unique technique (deduped
  across the tactics it spans), with tactics, platforms, D3FEND names, and
  tooling folded into `keywords`, consumed client-side by `/attack`'s search
  box via MiniSearch.

A technique with no pack at all would show on the matrix as grey (ATT&CK
metadata only) rather than being hidden -- that tier exists in the code and
schema, it's just empty right now since every technique has at least a
draft-tier pack. The matrix is meant to be honest about depth, not just
presence: purple and amber are a real signal of how much work has gone into
each technique, not a coat of paint.

## Local development

```bash
cd soc-response-atlas
npm install
npm run dev      # builds the API and site, then serves dist/ on http://127.0.0.1:4321
```

```bash
npm run build     # builds the static API and detections, then the site -> dist/
npm run typecheck # tsc --noEmit
npm run test:detections # engine unit tests
```

To exercise the build without the dev server:

```bash
npm run build:api   # regenerates public/api/* from content/recommendations/*.yaml
npm run build       # dist/ now contains the fully static site
npm run preview     # serves dist/ on http://127.0.0.1:4321
curl http://127.0.0.1:4321/api/recommendations/T1078.json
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

- Bringing the 212 amber-tier (`status: draft`) packs up to flagship depth —
  each one needs a human to actually think through its investigation steps,
  KQL, and escalation criteria the way the 10 purple ones got. The generator
  gives real D3FEND data and a real MITRE description as a starting point,
  not a finished analysis.
- The 82 amber-tier techniques with no real D3FEND mapping at all fell back
  to a generic placeholder (`D3-NTA` Network Traffic Analysis) rather than a
  fabricated specific one -- worth a manual pass to see whether D3FEND
  simply hasn't published a mapping yet, or whether these techniques
  genuinely sit outside D3FEND's current countermeasure taxonomy.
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

## Site build (no framework)

`site/build.ts` renders every page to HTML from the generated `public/api` files and the
engine content, bundles the three browser scripts with esbuild, and writes one stylesheet
made of `design/tokens.css`, `design/icons.css`, the shared app menu styles and
`site/css/atlas.css`. The shared menu (`design/app-menu/app-menu.html`) is split at build
time so its CSS and script ship as cached files. Pages declare a strict CSP (same-origin
scripts only). Layout: `site/shell.ts` (header, menu, footer), `site/pages/*` (templates),
`site/client/*` (browser code), `site/serve.ts` (local preview).

The previous Astro and Tailwind build was replaced: the site is four templates, and the
framework and its toolchain were most of the dependency and audit surface (413 packages,
now 36).
