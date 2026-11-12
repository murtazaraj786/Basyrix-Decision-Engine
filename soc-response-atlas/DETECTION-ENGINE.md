# Atlas Detection Engine: Sentinel, Splunk, Elastic and Sigma from one spec

Turns ATT&CK-mapped intent into SIEM detections, from two inputs:

```text
 blog post / advisory ──ingest──> threat report (reviewed) ──┐
                                                             ├─> Detection Spec (IR) ──> backends ──> KQL + ARM (sentinel)
 analyst-authored behaviour ─────────────────────────────────┘        │                   ├─> SPL + savedsearches.conf (splunk)
                                                                      │                   ├─> ES|QL + Kibana rule (elastic)
                                                                      │                   └─> Sigma rule + correlation (sigma)
                                                                      ├─> pseudo-code view
                                                                      └─> reference-interpreter tests
```

Specs, the CLI ingest and the compiled `/api/detections` files are produced at build time (`npm run build:api`). The same engine also runs in the browser on `/detections`.

## Pieces

| Path | Role |
| --- | --- |
| `schemas/detection-spec.ts` | The IR: `match` and `threshold` logic over canonical fields, entities, tests. |
| `schemas/threat-intel.ts` | Threat report: IOCs (typed, confidence, expiry) and TTPs mapped to ATT&CK. |
| `content/logsources.yaml` | Canonical, SIEM-neutral sources and typed fields (ECS-flavoured). |
| `content/siem/<siem>.yaml` | Canonical field -> table/column/expression for `sentinel`, `splunk` (CIM), `elastic` (ECS) and `sigma` (Sigma taxonomy). Leaving a field unmapped makes specs that use it fail closed on that SIEM, with the reason shown. |
| `content/detections/*.yaml` | Authored specs. |
| `content/intel/*.yaml` | Threat reports. |
| `engine/validate.ts` | Fail-closed linting: unknown fields, type mismatches, missing FIRE/SUPPRESS tests, Atlas technique/tactic checks. |
| `engine/evaluate.ts` | Reference interpreter: proves the logic on synthetic events before any SIEM sees it. |
| `engine/sentinel.ts` | KQL + single-rule ARM, using the standard Sentinel scheduled-rule shape and `*CustomEntity` columns. |
| `engine/splunk.ts` | SPL over CIM tags + a `savedsearches.conf` stanza (`enableSched = 0`). Strings compare through `lower()`; contains/starts/ends compile to anchored `match()` over an escaped literal, so a value is never a wildcard. Match rules filter on `_indextime` so the ingestion-lag overlap never re-alerts. |
| `engine/elastic.ts` | ES\|QL + a Kibana detection rule (`type: esql`, `enabled: false`, ATT&CK `threat` block with real tactic IDs) as JSON and `.ndjson` for Import rules. Uses `TO_LOWER`, `LOCATE`, `STARTS_WITH`, `ENDS_WITH`; `regex` fails closed (ES\|QL RLIKE is an anchored Lucene dialect with no case flag). |
| `engine/sigma.ts` | Sigma rule, one named selection per predicate so the boolean tree (including NOT) survives exactly; thresholds add a Sigma 2.0 correlation (`event_count` / `value_count`). The route to QRadar, Chronicle, LogScale and the rest via pySigma. |
| `engine/registry.ts` | The backend list. `sentinel` is primary: an authored spec must compile there or the build fails. Other backends record why a spec cannot be expressed and emit nothing. |
| `engine/sources.ts` | Data-source extraction for the Coverage page (see below). |
| `engine/ioc.ts` | IOC extraction (refang, filter) and IOC -> spec generation. |

## Workflow: from a blog post

```bash
npm run ingest:report -- <file|url|-> --id ACTOR-2026-01 --title "..." --published 2026-11-01 [--tlp CLEAR]
```

1. Writes a **draft** `content/intel/<id>.yaml` with `reviewed: false`. IOCs are regex-extracted, refanged, with private IPs and well-known benign domains removed. TTPs are not guessed.
2. Review every IOC (drop victim and reference infrastructure, set confidence and `valid_until`), add `ttps` with ATT&CK IDs, set `reviewed: true`.
3. `npm run build:detections` generates IOC detections (IP, domain incl. subdomains, hashes), each with auto-generated FIRE/SUPPRESS tests, and writes `public/api/intel/<id>.json` with **TTP coverage**: which reported techniques have an authored detection and which are gaps.
4. Write a spec in `content/detections/` for each gap. The Atlas pack for the technique (D3FEND, FP notes, reference KQL) is the starting point; the spec's tests must pass before it compiles.

## Guardrails (each exists because of a real failure mode)

- **No unreviewed IOC rules.** Scraped indicators include victims, researchers and CDNs.
- **TLP gate.** Only `tlp: CLEAR` output goes to `public/api` (served by Atlas). Everything else compiles to `.private/` (gitignored).
- **IOC expiry.** `valid_until` in the past drops the indicator at build time.
- **Generated rules ship `enabled: false`.** Validate in a Sentinel workspace you own before enabling. This project is personal; nothing here is tested in any employer or client tenant.
- **Type mismatches fail the build** (e.g. `event.code` is a string; `50126` is rejected, `"50126"` is accepted).
- **Fail closed per SIEM.** A field a SIEM cannot map throws `UnsupportedError` for that backend instead of emitting a dead query.
- **Sentinel limits enforced:** 15,000-char query, 14d queryPeriod, 5m minimum frequency, ingestion-lag allowance on match rules.

## Adding a SIEM

Implement `Backend` (`engine/backends.ts`), add `content/siem/<siem>.yaml`, register it in `engine/registry.ts`. The build, the browser generator and the tests pick it up from there. Add a test that a hostile value (quotes, regex metacharacters, pipes) stays a literal in the new language.

### What fails closed today, on purpose

- **Splunk, process hashes.** CIM `process_hash` is `SHA256=..,MD5=..` on some add-ons and a bare hash on others; map it in `splunk.yaml` for the add-on you run.
- **Splunk, process name on network events.** CIM Network_Traffic has no process field.
- **Elastic, `regex`.** Use contains/startswith/endswith.
- **Sigma, `event.outcome` on Entra sign-ins.** Sigma has only `ResultType`; ATL-002 therefore compiles for Sentinel, Splunk and Elastic but not Sigma.

## Coverage (`/coverage`)

`scripts/build-coverage.ts` writes `public/api/coverage.json` (public): every distinct detection query per SIEM (pack KQL/SPL/ES|QL plus Atlas's own compiled specs, de-duplicated by text, so one upstream rule credited to 17 techniques counts once) and the data sources it needs. `engine/sources.ts` does the extraction:

- **KQL:** statement and let-body heads, `union` operands as alternatives, inner `join` right sides as required, `leftouter`/`leftanti`/`lookup` right sides as optional; let-bound names, comments and string literals ignored; ASIM parsers classed separately (a page toggle counts them as present); `search *`, `externaldata` and scalar lets never produce a source.
- **SPL:** `index`, `sourcetype`, `datamodel`.
- **Elastic:** the ES|QL `FROM` list; otherwise the dataset an EQL or Kibana query filters on; otherwise the default integration indexes for its event category, marked inferred.

A query with no identifiable source is **unknown**, never covered. The page intersects this with a pasted inventory (Sentinel `Usage`, Splunk `tstats`, Elastic `_data_stream`) in the browser, ranks the single sources that would bring the most techniques back (high priority weighted x3), overlays the matrix, and exports an ATT&CK Navigator layer, a Markdown report and a CSV of dead detections. Measured on the current corpus: 303 Sentinel, 12 Splunk and 241 Elastic distinct queries, of which 1, 0 and 3 are unresolved.

## Known gaps in POC 1

- Sentinel mapping column choices (`DeviceNetworkEvents.RemoteUrl` host extraction, `DeviceProcessEvents` hashes) are **not yet validated against a workspace**. Run each compiled `.kql` in a personal or lab workspace and confirm source tables are non-empty before enabling anything.
- ATT&CK **Stealth** and **Defense Impairment** are mapped to Sentinel's `DefenseEvasion`; verify against the current Sentinel tactic enum.
- URL and email IOCs have no canonical logsource yet and are kept in the report only.
- Large IOC sets exceed the 15k query limit and need a watchlist-backed form (the build errors loudly rather than truncating).
- Overlapping runs (`run_every` < `window`) on threshold rules can re-alert the same spray; tune with Sentinel alert grouping.
- Rule GUIDs are derived from the spec id (SHA-256, custom UUID v8), so redeploys update instead of duplicating. If a rule's id changes, check the target workspace for the old rule first to avoid duplicates.

## Detection generator page (`/detections`)

**Access:** Atlas browsing (matrix, technique pages, `/api`) is public. The generator needs an account: the page `/detections`, its script `/assets/detections.js` and everything under `/api/detections` are guarded in the Atlas Worker (`protectedRoutes` in `frontends/atlas/src/index.js`, enforced in `frontends/shared/frontend.js`) before the asset store is asked for them. The rule is `atlas:write`, which every approved account holds (admin, customer, enterprise and tenant roles, `shield_atlas`, `soc`, `atlas`) and the anonymous guest and read-only `demo` role do not. Guests are sent to the access-denied page with Sign in and Create an account; scripts and API calls get a JSON 401 or 403. `scripts/test/frontend-gate.test.mjs` covers it, including path tricks (`//detections`, `/%64etections`, case changes).

Paste a blog post, advisory or IOC list, review the extracted indicators, attach ATT&CK techniques
and get detections for Sentinel, Splunk, Elastic and Sigma with pseudo-code and test results. One picker switches every card between SIEMs (remembered per browser); parity pills show where each rule compiles and why it does not. It runs entirely
in the browser: the engine modules are bundled by `site/build.ts` and the data they need (logsource
catalogue, Sentinel mapping, a slim slice of every Atlas pack, authored-detection coverage) is embedded
in the page as JSON. Nothing is uploaded.

- **Saved reports** are stored in the browser's IndexedDB (`site/client/report-store.ts`). Export writes a
  `schema: 1` JSON bundle; import is strict (`engine/report-bundle.ts`): size and count limits, unknown keys
  dropped, only http(s) URLs kept, and all values rendered as text, never HTML.
- **What it generates:** IOC detections (IP, domain with subdomains, hashes). Behavioural detections still
  come from authored specs; the page shows which reported techniques are covered and which are gaps.
- **Not built yet:** opt-in sync of saved reports to a Basyrix account (needs a Worker API, a D1 table and
  access control).
- **Browser check:** `test/e2e.cjs` drives the page end to end (extract, generate, save, reload, export,
  import, hostile import, CSP and network checks). It needs Playwright and a Chromium and is run by hand:
  `npm run build && npm run preview`, then `CHROME_BIN=... NODE_PATH=<dir with playwright> node test/e2e.cjs <outdir>`.
