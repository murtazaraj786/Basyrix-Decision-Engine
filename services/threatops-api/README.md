# threatops-api

ThreatOps's independent slice of the Decision Engine: DSL compilation, four
fail-closed policy gates for dark-web/breach threat intelligence response, a
D1-backed audit trail, and (unlike the other six engine services) a real
customer asset inventory + findings store with a risk-scoring engine. No
shared runtime with the other five DSL engines — `src/engine.ts` here is a
deliberate duplicate of the same file in `secops-api/`, `dataops-api/`,
`govops-api/`, `aiops-api/`, and `finops-api/`, extended with a `threatops`
engine origin and a fifth `emergency` severity tier (see the file's top for
why). `src/threat-intel.ts` is new — none of the other engines have domain
data beyond the shared audit trail.

This service is one buildable slice of the full "Basyrix ThreatOps Engine"
request (dark-web crawlers, IOC enrichment, multi-tenant RBAC/SSO, live
dashboards, Kafka/Kubernetes-scale ingestion). See
`spec/03-threatops-engine.md` for the complete architecture, and "Not yet
done" below for exactly what's implemented here vs designed-but-not-built.

## D1 database

Uses `basyrix-threatops` (created 2026-07-24, empty at creation). Also hosts
the `assets` and `findings` tables from `threat-intel.ts` — this is the one
engine service where the D1 database isn't audit-only, since asset inventory
and findings are core ThreatOps domain data, not worth a second binding for.

## Seeded content

4 policies, 4 workflows, mapped to SOC 2 and ISO 27001 (the two frameworks
the ThreatOps request names explicitly, vs the DORA/FCA/GDPR/PRA set the
other engines use for the UK/EU financial-services beachhead):

- `wf-001` leaked employee credential exposure → triage → gate
  (`governance.threatops.credential_exposure_response_v1`) → force credential
  reset + notify SOC → audit
- `wf-002` ransomware group victim listing → triage → gate
  (`governance.threatops.ransomware_listing_response_v1`) → create incident +
  notify SOC → audit
- `wf-003` Initial Access Broker listing → triage → gate
  (`governance.threatops.iab_listing_response_v1`) → revoke exposed access +
  notify SOC → audit
- `wf-004` leaked cloud credential → triage → gate
  (`governance.threatops.cloud_credential_leak_response_v1`) → revoke cloud
  credential + notify SOC → audit

Controls: `soc2.cc7.2` (Detection of security events), `iso27001.a5.7`
(Threat intelligence) — both mapped to all four policies.

Every policy carries `mitre_attack_techniques` (T1589.001/T1078,
T1486, T1133, T1552.001/T1078.004) — additive metadata not present on the
other engines' `Policy` type, feeding the MITRE Heatmap dashboard deliverable
the wider request asks for (not built here, see below).

`test/data.test.ts` asserts every seeded workflow compiles, every gate's
`policy_ref` resolves, every policy has a reasoner config, each policy's
allow conditions are satisfiable by its own workflow's triage output, and
every policy carries at least one MITRE technique.

## Asset inventory + findings (`src/threat-intel.ts`)

Beyond the shared DSL routes, this service implements:

- **Customer asset inventory** — `POST/GET /assets`, `GET/DELETE /assets/:id`.
  Covers all 16 asset types the spec names (company name, domain, subdomain,
  email domain, executive name, employee email, Azure tenant, AWS account,
  GCP org, IP range, ASN, hostname, brand, product, mobile app, GitHub org),
  persisted per-tenant in D1.
- **Findings ingestion** — `POST /findings/ingest` accepts an
  already-AI-classified finding (an `AIAnalysis` — threat category,
  confidence, severity, MITRE techniques, threat actor, campaign, malware
  family, credential validity likelihood, business impact, recommended
  actions — matching spec section 7) plus raw `RiskFactors`, correlates it
  against the tenant's asset inventory (`matchAssets`, a substring-match MVP
  tier of the AI Correlation Engine — see the function's doc comment for what
  a fuller entity-resolution version would add), and computes a 0–100 risk
  score with a documented weighted formula (`scoreRisk`) mapping to the
  five-tier Low/Medium/High/Critical/Emergency scale the spec asks for.
- **`GET /findings`, `GET /findings/:id`, `GET /risk-summary`** — read paths
  a dashboard would consume.
- Every finding category maps to the workflow that authorizes a response to
  it (`CATEGORY_WORKFLOW_MAP`) — ingestion never auto-triggers a run; it only
  surfaces which gated workflow applies, keeping the same fail-closed,
  human-in-the-loop posture as the rest of this codebase.

`test/threat-intel.test.ts` covers `matchAssets` and `scoreRisk` directly
(monotonicity, recency decay, clamping, tier boundaries); the ingest/asset
HTTP routes are covered in `test/index.test.ts`.

## First-party connectors (`src/connectors/`)

Two real, legal, fully-automated clearnet connectors — feeding
`ingestFinding()` directly, no manual searching:

- **`github-secret-scan.ts`** — polls GitHub's public code search API,
  scoped per monitored `github_org` asset, for six secret patterns (AWS
  access keys, private key blocks, GitHub PATs, Slack tokens, Azure storage
  connection strings, JWTs — `secret-patterns.ts`). GitHub's search is fuzzy
  full-text, so every hit is re-checked against our own regex before it's
  ever ingested.
- **`pastebin-scan.ts`** — searches a keyword-searchable paste-dump index
  (defaults to psbdmp.ws; overridable via `PASTEBIN_SEARCH_API_URL`) for each
  correlatable monitored asset, fetches candidate pastes from Pastebin's
  public `/raw/<id>` endpoint, and only ingests when a paste **both** matches
  a secret pattern **and** independently correlates against the asset
  inventory — two-factor confirmation, since paste search alone is an
  unscoped firehose (unlike GitHub's `org:` filter). Pastebin's *official*
  scraping API needs a paid, static-IP-whitelisted account, incompatible
  with a Worker's dynamic outbound IPs — see the file's doc comment for why
  this connector doesn't use it.
- **`registry.ts`** — the extension point. Adding another clearnet source
  (a security-blog RSS poller, Stack Overflow, GitLab/Codeberg) is one file
  exporting a `run(env, tenantId)` shaped like the two above, plus one
  registry entry.

Every secret found is redacted (`redactSecret` — first/last 4 characters
only) before it's ever persisted as `raw_excerpt`.

**Routes**: `GET /connectors` (list), `POST /connectors/run` (run every
connector for a tenant), `POST /connectors/:id/run` (run one). **Automated
trigger**: `wrangler.toml`'s `[triggers] crons` fires every registered
connector for every tenant on file every 6 hours via the exported
`scheduled` handler in `index.ts` — no manual invocation required once
`GITHUB_TOKEN` is set as a secret.

**Deliberately not built**: Tor/Telegram/Discord collection. Real dark-web
monitoring needs proper legal authorization and dedicated collection
infrastructure (Tor egress, per-venue trust-building) that don't exist yet —
see `spec/03-threatops-engine.md` §4. `SOURCE_TYPES` in `threat-intel.ts`
already enumerates that surface so a future connector slots into the same
registry once that groundwork is in place.

`test/connectors.test.ts` covers both connectors against a mocked `fetch`
(pattern classification, redaction, two-factor correlation, no-op-without-
credentials behavior, best-effort per-query error isolation) plus the
registry; `test/index.test.ts` covers the HTTP routes.

## API

Same shared-DSL routes as every other engine service (`GET /health`,
`POST /workflows/compile`, `GET/POST /workflows`, `GET /policies`,
`GET /reasoners`, `POST /decisions`, `POST /runs`, `GET /audit`,
`GET /compliance`) plus the asset/findings routes above. See
`services/README.md` for the full shared route table.

## Not yet done

Named explicitly, matching this repo's convention of saying what's designed
but not built rather than letting a README imply more than exists:

- **Dark-web/Telegram/Discord crawlers.** GitHub and Pastebin (the clearnet,
  always-legal surface) are implemented — see "First-party connectors"
  above. Tor/Telegram/Discord collection is not, and deliberately so until
  real legal authorization and dedicated collection infrastructure exist;
  `SOURCE_TYPES` in `threat-intel.ts` already enumerates that surface and
  `licensed_ti_feed` documents the intended path once it's ready (buying
  vetted dark-web coverage from a vendor — Flashpoint, Recorded Future, KELA,
  SpyCloud and similar — the same pattern `secops/soc-monitor` already uses
  for URLhaus/ThreatFox rather than re-implementing malware collection).
- **AI classification is not called from this service.** `POST
  /findings/ingest` expects the `ai` field pre-populated. Wiring a live
  classifier (a `reason` node against `engine.ts`'s existing LLM-provider
  plumbing, given a raw artifact) is the natural next step but out of scope
  here — see `spec/03-threatops-engine.md`'s AI Architecture section.
  IOC enrichment (VirusTotal, AbuseIPDB, GreyNoise, Shodan, CISA KEV, NVD,
  passive DNS, WHOIS, SSL cert intelligence) is likewise designed in the spec
  but not called from any code path here.
- **No SOC Monitor bridge.** `secops-api` pushes its `RunResult`s to
  `secops/soc-monitor`'s dashboard best-effort; this service doesn't yet,
  since soc-monitor's schemas weren't verified to have a threat-intel-shaped
  ingest surface (ransomware listings, credential leaks, risk tiers) —
  building a bridge against an unverified shape risks silently mismatching
  it. Worth doing once soc-monitor's ingest surface is checked.
- **No multi-tenant RBAC/SSO.** `tenant_id` is a plain string field on every
  asset/finding row — real tenant isolation, RBAC, Entra ID/Okta SSO, and API
  keys are unimplemented; anyone who can reach this Worker can read/write any
  tenant's data. Fine for the current single-tenant MVP context, a real gap
  before onboarding a second customer.
- **No dashboards.** The spec's fourteen dashboard views are wireframed in
  `spec/03-threatops-engine.md` only; `GET /risk-summary` is the one
  aggregate read route a dashboard would consume today.

## Local development

```bash
cd services/threatops-api
npm install
npm run dev
npm run typecheck
npm run test
```

## Deploy

```bash
npm run deploy
```

Wired into CI: `.github/workflows/deploy-workers.yml` deploys this (and the
other seven Worker services) on every push touching `services/*-api/**` from
`main` or an enabled dev branch — this service's dev branch was
deliberately *not* added to that trigger list as part of this change (see
that file), so nothing here auto-deploys to the live Cloudflare account
until that's opted in.
