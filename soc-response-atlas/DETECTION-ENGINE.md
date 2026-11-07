# Atlas Detection Engine (POC 1: Microsoft Sentinel)

Turns ATT&CK-mapped intent into SIEM detections, from two inputs:

```text
 blog post / advisory ──ingest──> threat report (reviewed) ──┐
                                                             ├─> Detection Spec (IR) ──> backend ──> KQL + ARM
 analyst-authored behaviour ─────────────────────────────────┘        │                    (sentinel)
                                                                      ├─> pseudo-code view
                                                                      └─> reference-interpreter tests
```

Everything runs at build time (`npm run build:api`), consistent with Atlas being static-first.

## Pieces

| Path | Role |
| --- | --- |
| `schemas/detection-spec.ts` | The IR: `match` and `threshold` logic over canonical fields, entities, tests. |
| `schemas/threat-intel.ts` | Threat report: IOCs (typed, confidence, expiry) and TTPs mapped to ATT&CK. |
| `content/logsources.yaml` | Canonical, SIEM-neutral sources and typed fields (ECS-flavoured). |
| `content/siem/sentinel.yaml` | Canonical field -> Sentinel table/column/KQL expression. One file per SIEM. |
| `content/detections/*.yaml` | Authored specs. |
| `content/intel/*.yaml` | Threat reports. |
| `engine/validate.ts` | Fail-closed linting: unknown fields, type mismatches, missing FIRE/SUPPRESS tests, Atlas technique/tactic checks. |
| `engine/evaluate.ts` | Reference interpreter: proves the logic on synthetic events before any SIEM sees it. |
| `engine/sentinel.ts` | KQL + single-rule ARM, using the standard Sentinel scheduled-rule shape and `*CustomEntity` columns. |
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

Implement `Backend` (`engine/backends.ts`), add `content/siem/<siem>.yaml`, register it in `scripts/build-detections.ts`. Atlas packs already carry `spl` and `esql` slots, so Splunk and Elastic are the natural next backends.

## Known gaps in POC 1

- Sentinel mapping column choices (`DeviceNetworkEvents.RemoteUrl` host extraction, `DeviceProcessEvents` hashes) are **not yet validated against a workspace**. Run each compiled `.kql` in a personal or lab workspace and confirm source tables are non-empty before enabling anything.
- ATT&CK **Stealth** and **Defense Impairment** are mapped to Sentinel's `DefenseEvasion`; verify against the current Sentinel tactic enum.
- URL and email IOCs have no canonical logsource yet and are kept in the report only.
- Large IOC sets exceed the 15k query limit and need a watchlist-backed form (the build errors loudly rather than truncating).
- Overlapping runs (`run_every` < `window`) on threshold rules can re-alert the same spray; tune with Sentinel alert grouping.
- Rule GUIDs are derived from the spec id (SHA-256, custom UUID v8), so redeploys update instead of duplicating. If a rule's id changes, check the target workspace for the old rule first to avoid duplicates.
