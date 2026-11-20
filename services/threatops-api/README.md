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

## Watchlist / reputation protection (`src/threat-intel.ts`)

A watchlist term is a lighter-weight sibling of an asset: "tell me any time
this word/phrase shows up anywhere," used where the bar for surfacing a
finding is lower than credential correlation needs (a brand or exec name
turning up in a security blog is itself the signal, not proof of a leak — see
the `WatchlistTerm` doc comment for the full reasoning). **Routes**:
`POST/GET /watchlist`, `DELETE /watchlist/:id`. Consumed by
`security-blog-rss.ts` below.

## First-party connectors (`src/connectors/`)

Six real, legal, fully-automated connectors — five clearnet + one breach-
index API — feeding `ingestFinding()` directly, no manual searching:

- **`github-secret-scan.ts`** — polls GitHub's public code search API,
  scoped per monitored `github_org` asset, for six secret patterns (AWS
  access keys, private key blocks, GitHub PATs, Slack tokens, Azure storage
  connection strings, JWTs — `secret-patterns.ts`) plus a filename sweep
  (`.env`, `credentials`, `secrets.yml`, `appsettings.json`, `id_rsa`) for
  leaked dev-credential files a pattern-keyword search alone would miss.
  GitHub's search is fuzzy full-text, so every hit is re-checked against our
  own regex before it's ever ingested.
- **`gitlab-secret-scan.ts`** — same idea against GitLab's public blob
  search API. No `gitlab_org`-shaped asset exists, so this searches by
  `domain`/`company_name`/`github_org` value + pattern keyword instead of an
  org-scoped filter — broader and noisier than GitHub's `org:` search, so
  (like Pastebin below) it requires a pattern match **and** independent
  asset correlation before ingesting.
- **`pastebin-scan.ts`** — searches a keyword-searchable paste-dump index
  (defaults to psbdmp.ws; overridable via `PASTEBIN_SEARCH_API_URL`) for each
  correlatable monitored asset, fetches candidate pastes from Pastebin's
  public `/raw/<id>` endpoint, two-factor confirmation as above. Pastebin's
  *official* scraping API needs a paid, static-IP-whitelisted account,
  incompatible with a Worker's dynamic outbound IPs — see the file's doc
  comment for why this connector doesn't use it.
- **`dehashed-scan.ts`** — queries DeHashed's paid breach-search API per
  monitored `domain`/`email_domain` asset. A legitimate "buy the data"
  service, same category as Have I Been Pwned. No-op without
  `DEHASHED_API_KEY`.
- **`leakcheck-scan.ts`** — queries LeakCheck per monitored `employee_email`
  asset. Uses LeakCheck's free public no-key endpoint by default (genuinely
  zero-config); set `LEAKCHECK_API_KEY` to upgrade to their authenticated v2
  API for fuller results.
- **`security-blog-rss.ts`** — polls a configurable list of security
  research blog RSS/Atom feeds (sane defaults built in) and ingests a
  finding whenever an item mentions a monitored `company_name`/`brand`/
  `executive_name`/`product` asset **or** an explicit watchlist term — this
  is the reputation-protection connector. Any CVE ID mentioned in a matched
  item is enriched via `enrichment/cve-enrichment.ts` (NVD + CISA KEV) and
  factored into the finding's severity.
- **`registry.ts`** — the extension point. Adding another source (Stack
  Overflow, Codeberg, another breach index) is one file exporting a
  `run(env, tenantId)` shaped like the above, plus one registry entry.

Every secret found is redacted (`redactSecret` — first/last 4 characters
only) before it's ever persisted as `raw_excerpt`; DeHashed/LeakCheck
findings never store the raw password field either, only whether one was
present.

**Routes**: `GET /connectors` (list), `POST /connectors/run` (run every
connector for a tenant), `POST /connectors/:id/run` (run one). **Automated
trigger**: `wrangler.toml`'s `[triggers] crons` fires every registered
connector for every tenant on file every 6 hours via the exported
`scheduled` handler in `index.ts` — no manual invocation required once the
relevant secrets are set (each connector is independently no-op-safe
without its own credentials, so partial configuration is fine).

**Deliberately not built**: Tor/Telegram/Discord collection. Real dark-web
monitoring needs proper legal authorization and dedicated collection
infrastructure (Tor egress, per-venue trust-building) that don't exist yet —
see `spec/03-threatops-engine.md` §4. `SOURCE_TYPES` in `threat-intel.ts`
already enumerates that surface so a future connector slots into the same
registry once that groundwork is in place.

`test/connectors.test.ts` covers all six connectors against a mocked
`fetch` (pattern classification, redaction, two-factor correlation, no-op-
without-credentials behavior, best-effort per-query error isolation) plus
the registry; `test/index.test.ts` covers the HTTP routes.

## IOC enrichment (`src/enrichment/`)

Two of the spec's named enrichment sources are implemented, both public/
free: **`cisa-kev.ts`** (CISA's Known Exploited Vulnerabilities catalog,
no key needed, 6h in-module cache) and **`nvd.ts`** (CVSS score/severity +
description, works without a key at a lower rate limit).
**`cve-enrichment.ts`** combines both and extracts CVE IDs from free text
(`extractCveIds`). **Route**: `GET /enrich/cve/:id`. VirusTotal, AbuseIPDB,
GreyNoise, Shodan, passive DNS, WHOIS, and SSL certificate intelligence
remain unimplemented — see "Not yet done".

## Live-telemetry correlation (`src/correlation/`)

**`entra-signin.ts`** implements the spec's headline correlation example —
leaked credential → recent Entra ID sign-in → impossible travel → high-risk
alert. Two-tier detection: trusts Microsoft Entra's own P2 risk detection
(`riskEventTypes_v2` on the `signIn` resource) when available, and falls
back to a first-party geo-velocity check (haversine distance vs elapsed
time between consecutive sign-ins) when it isn't. **Route**: `POST
/correlate/entra-signin` `{employee_email, since?}`. Requires
`AZURE_GRAPH_TENANT_ID`/`AZURE_GRAPH_CLIENT_ID`/`AZURE_GRAPH_CLIENT_SECRET`
(an app registration with `AuditLog.Read.All`); returns `checked: false`
without them rather than failing. Not yet wired to auto-fire when a
`credential_leak` finding is ingested — it's an on-demand/schedulable route
today, not part of the ingest path itself.

## API

Same shared-DSL routes as every other engine service (`GET /health`,
`POST /workflows/compile`, `GET/POST /workflows`, `GET /policies`,
`GET /reasoners`, `POST /decisions`, `POST /runs`, `GET /audit`,
`GET /compliance`) plus the asset/findings/watchlist/connector/correlation/
enrichment routes above. See `services/README.md` for the full shared route
table, and `openapi.yaml` for the complete spec of ThreatOps-specific routes.

## Not yet done

Named explicitly, matching this repo's convention of saying what's designed
but not built rather than letting a README imply more than exists:

- **Dark-web/Telegram/Discord crawlers.** Six clearnet/breach-index
  connectors are implemented — see "First-party connectors" above.
  Tor/Telegram/Discord collection is not, and deliberately so until real
  legal authorization and dedicated collection infrastructure exist;
  `SOURCE_TYPES` in `threat-intel.ts` already enumerates that surface and
  `licensed_ti_feed` documents the intended path once it's ready (buying
  vetted dark-web coverage from a vendor — Flashpoint, Recorded Future, KELA,
  SpyCloud and similar — the same pattern `services/secops-portal` already uses
  for URLhaus/ThreatFox rather than re-implementing malware collection).
- **AI classification is not called from this service.** `POST
  /findings/ingest` still expects the `ai` field pre-populated — connectors
  build it from regex/keyword heuristics (`secret-patterns.ts`), not a real
  classifier. Wiring a live classifier (a `reason` node against `engine.ts`'s
  existing LLM-provider plumbing, given a raw artifact) is the natural next
  step — see `spec/03-threatops-engine.md`'s AI Architecture section.
  VirusTotal/AbuseIPDB/GreyNoise/Shodan/passive-DNS/WHOIS/SSL-cert
  enrichment remain undone (NVD + CISA KEV are done, see above).
- **Entra sign-in correlation isn't auto-triggered.** The route exists and
  works; nothing calls it automatically when a `credential_leak` finding
  matching an `employee_email` asset is ingested yet.
- **No SOC Monitor bridge.** `secops-api` pushes its `RunResult`s to
  `services/secops-portal`'s dashboard best-effort; this service doesn't yet,
  since soc-monitor's schemas weren't verified to have a threat-intel-shaped
  ingest surface (ransomware listings, credential leaks, risk tiers) —
  building a bridge against an unverified shape risks silently mismatching
  it. Worth doing once soc-monitor's ingest surface is checked.
- **No multi-tenant RBAC/SSO.** `tenant_id` is a plain string field on every
  asset/finding/watchlist row — real tenant isolation, RBAC, Entra ID/Okta
  SSO, and API keys are unimplemented; anyone who can reach this Worker can
  read/write any tenant's data. Fine for the current single-tenant MVP
  context, a real gap before onboarding a second customer.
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
