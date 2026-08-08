# ThreatOps Engine — Architecture (v0)

> Companion to `00-master-architecture.md`. That doc's "Parked" banner applies
> to the cross-engine Fabric backbone story, not to individual engines —
> ThreatOps is a real engine being built the same way SecOps was: land the
> DSL-engine slice first (`services/threatops-api/`), design the rest here so
> the next slice has a map. Where this doc describes something not yet built,
> it says so; see `services/threatops-api/README.md`'s "Not yet done" for the
> current line.

## 0. What this is, and what it deliberately is not

The originating request asks for an enterprise dark-web monitoring platform
at the scale of Recorded Future / Flashpoint / KELA — Kafka, Kubernetes, a
Python/Go/Rust polyglot backend, home-grown Tor/Telegram/Discord crawlers,
millions of monitored assets. Basyrix is a Cloudflare Workers monorepo (see
`services/README.md`): seven Workers, D1, no Kafka, no Kubernetes, no
crawler fleet. Rather than bolt a second, disconnected stack onto this repo
to chase the generic spec literally, this document maps that request onto
what this platform actually is, and is explicit about the gap:

| Generic ask | Here |
|---|---|
| Python/Go/Rust polyglot crawler fleet | Partly built: six first-party connectors (GitHub, GitLab, Pastebin, DeHashed, LeakCheck, security-blog RSS) run on a schedule, see §4. Tor/Telegram/Discord collection is not built — needs legal authorization + dedicated infrastructure first; `licensed_ti_feed` + `POST /findings/ingest` is the intended integration point for a vendor feed once that exists |
| Kafka/NATS event bus | Cloudflare Queues (§3) — same trigger→normalize→classify→correlate→score→notify shape, Workers-native primitives instead |
| PostgreSQL + OpenSearch + Redis | D1 (SQLite-based, per-engine database) for structured data; no search index or cache layer yet, see §9 |
| Kubernetes deployment | Not applicable — Workers are already serverless/auto-scaling; §9 covers what *would* need Kubernetes-shaped infrastructure and why |
| Multi-tenant RBAC/SSO across thousands of customers | Designed in §8, not implemented — `tenant_id` is a plain unauthenticated field today |

Section §9 ("Scaling strategy") is where the generic ask and the real stack
reconnect: at what point does an actual crawler fleet or a real message bus
become necessary, and what would that look like bolted onto this repo.

## 1. Component diagram

```mermaid
flowchart TB
    subgraph Collection["Collection"]
        GH[GitHub public code search<br/>implemented: connectors/github-secret-scan.ts]
        PB[Pastebin public paste search<br/>implemented: connectors/pastebin-scan.ts]
        TI[Licensed dark-web TI feed<br/>not built — needs legal authorization first, see §4]
        RW[Ransomware leak-site trackers<br/>not built]
    end

    subgraph Ingest["threatops-api (this service)"]
        API[Hono routes<br/>index.ts]
        TIL[threat-intel.ts<br/>match + score]
        ENG[engine.ts<br/>DSL compiler / gate / audit]
        D1[(D1: basyrix-threatops<br/>assets, findings, audit)]
    end

    subgraph Response["Gated response (engine.ts, existing)"]
        REASON[reason node<br/>LLM triage]
        GATE[gate node<br/>fail-closed policy]
        ACTION[action node<br/>thin_proxy connector]
        AUDIT[audit node<br/>D1 evidence]
    end

    subgraph Downstream["Downstream systems (native/adapter connectors)"]
        IDP[Entra ID / Okta]
        CLOUD[AWS / Azure / GCP IAM]
        ITSM[Ticketing]
        NOTIFY[Power Automate / n8n / Tines]
    end

    TI --> API
    GH --> API
    PB --> API
    RW --> API
    API --> TIL
    TIL --> D1
    API -->|/runs| ENG
    ENG --> REASON --> GATE --> ACTION --> AUDIT
    AUDIT --> D1
    ACTION --> IDP
    ACTION --> CLOUD
    ACTION --> ITSM
    ACTION --> NOTIFY
```

## 2. Data model

Implemented in `services/threatops-api/src/threat-intel.ts`, persisted in
the `basyrix-threatops` D1 database.

```mermaid
erDiagram
    ASSET {
        text id PK
        text tenant_id
        text type "16 types: domain, subdomain, email_domain, executive_name, employee_email, azure_tenant, aws_account, gcp_org, ip_range, asn, hostname, brand, product, mobile_app, github_org, company_name"
        text value
        text criticality "low | medium | high"
        text tags "JSON array"
        text added_at
    }
    FINDING {
        text id PK
        text tenant_id
        text category "credential_leak | cloud_credential_leak | ransomware_listing | iab_listing | dark_web_mention | paste_site_leak | breach_repository | malware_c2 | executive_impersonation"
        text source "JSON: {type, name, collected_at}"
        text raw_excerpt
        text matched_assets "JSON array of Asset.id"
        text ai "JSON: AIAnalysis"
        text risk "JSON: RiskScore {score, tier, factors}"
        text status "new | triaged | actioned | dismissed"
        text created_at
        text recommended_workflow_id FK
    }
    WATCHLIST {
        text id PK
        text tenant_id
        text term
        text notes
        text added_at
    }
    AUDIT {
        text audit_id PK
        text ts
        text workflow_id FK
        text policy_id FK
        text policy_version
        text result
        text log_fields "JSON"
    }
    FINDING }o--o{ ASSET : "matched_assets (correlation)"
    FINDING }o--o{ WATCHLIST : "reputation-protection match (security-blog-rss.ts)"
    FINDING }o--|| AUDIT : "workflow run writes evidence"
```

`matched_assets` and `ai`/`risk` are stored as JSON columns rather than
normalized tables — D1 (SQLite) makes this a reasonable MVP tradeoff given
findings volume is expected to stay in the thousands, not millions, until
§9's scale threshold is hit; see that section for when to normalize.

## 3. Event pipeline

The spec's requested pipeline (`Crawler → Queue → Normalizer → TI Store → AI
→ Correlation → Risk → Notification → API → Dashboard`) mapped onto what
exists today plus the Workers-native primitives the next slice would use:

```mermaid
flowchart LR
    A[Collection<br/>vendor feed / connector] -->|not yet built| Q[Cloudflare Queue<br/>threatops-ingest]
    Q -->|not yet built| N[Normalizer Worker<br/>dedupe + shape]
    N -->|POST /findings/ingest, exists| S[(D1: findings<br/>Threat Intel Store)]
    S --> C[Correlation<br/>matchAssets, exists — MVP substring tier]
    C --> R[Risk Engine<br/>scoreRisk, exists]
    R --> W{Recommended workflow?<br/>CATEGORY_WORKFLOW_MAP, exists}
    W -->|yes| RUN[POST /runs → engine.ts<br/>reason → gate → action → audit]
    W -->|no| DASH[Dashboard read via<br/>GET /findings, /risk-summary]
    RUN --> NOTIFY[Notification<br/>adapter connector, exists]
    RUN --> DASH
```

Today, a caller (a future crawler/vendor-feed adapter, or a human/script
during MVP) calls `POST /findings/ingest` directly with a pre-classified
`AIAnalysis` and `RiskFactors` — the Queue and Normalizer stages collapse
into that one synchronous call. Splitting them out becomes worth it once
ingest volume needs backpressure or multiple producers (§9).

## 4. Collection strategy

**Clearnet + breach indexes: built.** `services/threatops-api/src/connectors/`
has six real, fully-automated first-party connectors, all scheduled via
`wrangler.toml`'s `[triggers] crons` (every 6 hours, no manual invocation):

- `github-secret-scan.ts` — polls GitHub's public code search API, scoped
  per monitored `github_org` asset, for six secret patterns plus a
  dev-credential filename sweep (`.env`, `credentials`, etc.); every hit is
  re-confirmed against Basyrix's own regex before ingestion (GitHub's search
  is fuzzy full-text, not a secret scanner).
- `gitlab-secret-scan.ts` — the same idea against GitLab's public blob
  search, unscoped by org so it requires two-factor confirmation (see below).
- `pastebin-scan.ts` — searches a keyword-indexed paste-dump API for each
  correlatable monitored asset, fetches candidates from Pastebin's public
  `/raw/<id>` endpoint, and requires **two-factor confirmation** (a secret
  pattern match *and* independent asset correlation) before ingesting, since
  paste search alone is an unscoped firehose.
- `dehashed-scan.ts` / `leakcheck-scan.ts` — query commercial breach-search
  APIs (DeHashed, LeakCheck) per monitored domain/email — the same "buy the
  data" category as Have I Been Pwned, not collection.
- `security-blog-rss.ts` — polls security research blog feeds for mentions
  of monitored brands/execs/products or explicit watchlist terms (the
  reputation-protection use case), enriching any CVE mentioned via NVD/CISA
  KEV (§ IOC enrichment, below).

`connectors/registry.ts` is the extension point for more sources (Stack
Overflow, Codeberg, another breach index) — one file + one registry entry,
no changes needed elsewhere. See `services/threatops-api/README.md`'s
"First-party connectors" section for the full detail and test coverage.

**IOC enrichment: partly built.** `src/enrichment/cisa-kev.ts` (CISA Known
Exploited Vulnerabilities catalog, public, no key) and `src/enrichment/nvd.ts`
(CVSS score/severity, public, optional key for a higher rate limit) are
implemented and combined in `cve-enrichment.ts`, exposed at
`GET /enrich/cve/:id` and used automatically by `security-blog-rss.ts`.
VirusTotal, AbuseIPDB, GreyNoise, Shodan, passive DNS, WHOIS, and SSL
certificate intelligence — the rest of the spec's enrichment list — remain
unimplemented.

**Dark web (Tor/Telegram/Discord): deliberately not built.** Production
dark-web monitoring platforms buy this coverage rather than crawl it
themselves — Tor marketplace/forum access requires sustained relationship
and reputation building per venue, Telegram/Discord channel access requires
manual infiltration and constant channel churn tracking, and getting this
wrong risks both operational safety and legal exposure. Building it now,
ahead of real legal authorization and dedicated collection infrastructure,
isn't the right call. This is also why `secops/soc-monitor` already pulls
URLhaus and ThreatFox as vetted feeds instead of re-implementing malware
sample collection: this engine's `SOURCE_TYPES` (in `threat-intel.ts`)
includes `licensed_ti_feed` as the intended default once that groundwork
exists — a vendor (Flashpoint, Recorded Future, KELA, SpyCloud, Constella,
DarkOwl and similar all offer this as an API) does the collection and
normalization; `POST /findings/ingest` is where their webhook or polling
adapter would land, same integration point the two clearnet connectors
already use.

## 5. AI architecture

Two AI surfaces, both reusing `engine.ts`'s existing multi-provider reasoner
(Workers AI / self-hosted / Azure AI Foundry, live-with-mock-fallback) rather
than introducing a second LLM integration:

1. **Triage (`reason` nodes, implemented)** — each of the 4 seeded workflows'
   `triage` node classifies a finding into a binary decision + confidence +
   rationale immediately ahead of its policy gate (e.g. `confirmed_exposure`
   vs `stale_or_invalid`). This is deliberately narrow: one decision, gating
   one response, exactly the "no silent LLM decisions" invariant `engine.ts`
   enforces (`rationale_required` is non-optional).
2. **Findings classification (designed, not implemented)** — the fuller "AI
   Threat Classification" ask (threat category, MITRE mapping, actor
   attribution, campaign, malware family, credential validity likelihood,
   business impact, recommended actions — the `AIAnalysis` shape already
   defined in `threat-intel.ts`) is a separate, earlier-pipeline classifier
   that would run *before* `POST /findings/ingest`, on raw collected text. It
   is not a `reason` node today (`reason` nodes gate a specific downstream
   action; this classifies an artifact with no gate yet chosen) — the natural
   shape is a dedicated `classifyFinding()` reusing `engine.ts`'s
   `liveReason`/`mockReason` machinery against a structured-output prompt,
   called from a normalizer stage (§3) or directly by a first-party
   connector.

AI Recommendations (executive summary, SOC playbook, KQL/Sigma/YARA,
firewall/identity/cloud remediation) are a further LLM call over an already-
classified, already-scored finding, and share the same reasoner plumbing;
not implemented, tracked as a `POST /findings/:id/recommendations` route for
the next slice.

## 6. Correlation engine

Two tiers, both implemented:

1. **Static asset-identifier matching** — `matchAssets()`/`matchWatchlist()`
   (`threat-intel.ts`): does a monitored asset's identifier, or an explicit
   watchlist term, literally appear in a finding's text. Substring-match
   MVP tier, used by every connector.
2. **Live-telemetry correlation** — `src/correlation/entra-signin.ts`
   implements the spec's fuller example verbatim:

   ```
   Leaked Azure credential → recent Azure sign-in → impossible travel →
   high-risk alert
   ```

   Given a monitored employee's UPN, it queries Microsoft Graph's
   `/auditLogs/signIns` for recent activity and checks Entra's own P2 risk
   detection (`riskEventTypes_v2` — `unlikelyTravel`, `leakedCredentials`,
   `anonymizedIPAddress`, `maliciousIPAddress`) first, falling back to a
   first-party geo-velocity check (haversine distance between consecutive
   sign-ins' coordinates vs elapsed time, flagged past ~900 km/h) when P2
   isn't licensed. Exposed at `POST /correlate/entra-signin`, requires an
   Entra app registration with `AuditLog.Read.All`.

**Not yet wired**: this correlation doesn't fire automatically when a
`credential_leak` finding is ingested — it's an on-demand/schedulable route
today. Auto-firing it (and folding the result into the finding's risk score)
is the natural next step. EDR and SIEM read-side correlation (Defender,
Sentinel) remain undesigned beyond this one Entra sign-in slice.

## 7. Risk scoring

Implemented in `scoreRisk()` (`threat-intel.ts`). Weighted sum of six
0–1 factors plus a recency decay and a flat known-exploitation bonus:

| Factor | Weight |
|---|---|
| Exposure | 20 |
| Business criticality | 20 |
| Exploitability | 15 |
| Credential sensitivity | 15 |
| Attack surface | 10 |
| Threat actor reputation | 10 |
| Recency (linear decay to 0 over 30 days) | 5 |
| Known exploitation (flat bonus if true) | +5 |

```mermaid
flowchart LR
    F[RiskFactors 0-1 each] --> W[Weighted sum, 0-100]
    W --> T{Tier}
    T -->|"< 30"| LOW[Low]
    T -->|"30-54"| MED[Medium]
    T -->|"55-74"| HIGH[High]
    T -->|"75-89"| CRIT[Critical]
    T -->|">= 90"| EMER[Emergency]
```

"Customer environment" from the spec's factor list is folded into
`business_criticality` (the matched asset's own `criticality` field) rather
than kept as a separate input — see `RiskFactors`'s doc comment in
`threat-intel.ts`.

## 8. Multi-tenant architecture (designed, not implemented)

Current state: `tenant_id` is a free-text field on every asset/finding row,
with no authentication, RBAC, or isolation enforcement — any caller who can
reach the Worker can read or write any tenant's data. This is acceptable for
a single-tenant MVP context and a real gap before a second customer onboards.
Planned shape, consistent with how the rest of Basyrix is built (Cloudflare-
native, no new infra class introduced):

- **AuthN**: Cloudflare Access (Zero Trust) in front of the Worker for
  internal/analyst users; API keys (hashed, stored in D1, checked in Hono
  middleware) for programmatic/customer integrations — same shape
  `automations-api` would need and neither service has built yet.
  Entra ID / Okta SSO via Access's IdP federation for enterprise customers.
- **AuthZ**: RBAC roles (`admin`, `analyst`, `read_only`) scoped per
  `tenant_id`, enforced in Hono middleware ahead of every route — the
  natural place given `engine.ts`'s existing fail-closed philosophy: no
  `tenant_id` claim on the request, no data back, not "return everything and
  hope the client filters."
- **Isolation**: today's shared-D1-with-`tenant_id`-column model is fine up
  to the low thousands of tenants; §9 covers when per-tenant D1 databases
  (mirroring the per-engine pattern this repo already uses) become worth the
  operational overhead.
- **Audit**: `engine.ts`'s existing `audit` table already captures every
  gate decision; extending it with an actor/tenant identity column is a
  small addition once AuthN exists, not a redesign.

## 9. Scaling strategy

Where the generic Kafka/Kubernetes/millions-of-assets ask reconnects with
reality, in order of when each becomes necessary rather than built
speculatively:

1. **Now → low thousands of assets/findings per tenant, single-digit
   tenants**: current shape (D1 + Workers) holds without changes.
2. **Findings ingest volume needs backpressure or multiple producers**
   (a real crawler fleet, several vendor feeds firing concurrently): split
   `POST /findings/ingest` into `Cloudflare Queue → consumer Worker`, so a
   burst from one feed doesn't block another producer's request. This is the
   first infrastructure addition, and it's still Workers-native (no Kafka).
3. **D1's per-database size/QPS ceiling approached** (D1 is SQLite-based;
   fine for structured records at this findings volume, not built for
   full-text search across millions of raw excerpts): add OpenSearch/
   Elasticsearch (or Cloudflare's Vectorize for embedding-based search) as a
   read-side index fed by the same ingest path, D1 stays the source of
   truth. This is where "PostgreSQL + OpenSearch" from the generic spec
   partially reappears — as a search index, not a replacement for D1.
4. **Millions of monitored assets across thousands of tenants**: this is
   where the generic ask's Kubernetes/Kafka stack genuinely becomes
   justified — a Workers-per-request model isn't the right shape for
   sustained, stateful crawler processes (long-lived Tor circuit/session
   management, rate-limited scraping loops) even though the ingest/API/
   dashboard layer can stay on Workers. The honest answer at that scale:
   crawler fleet on Kubernetes (or a managed container platform) publishing
   into the same Cloudflare Queue this service already exposes at stage 2,
   keeping the ingest contract stable while only the collection layer
   changes infrastructure class.

## 10. Security architecture

Mapped onto Cloudflare-native controls per the request's "Security
Requirements" list:

| Requirement | Here |
|---|---|
| Encrypt sensitive data | D1 encrypts at rest by default (Cloudflare-managed); secrets (`BASYRIX_LLM_API_KEY` etc.) via `wrangler secret put`, never committed — same pattern every engine service already uses |
| RBAC | Designed, §8 — not implemented |
| Tenant isolation | Designed, §8 — not implemented |
| Secret management | `wrangler secret put`, existing convention |
| Rate limiting | Not implemented; Cloudflare's edge rate-limiting rules (WAF) are the natural fit, applied at the zone/route level rather than in Worker code |
| Audit logging | Implemented — `engine.ts`'s `audit` table, one row per gate decision and per workflow run |
| Zero-trust | Cloudflare Access (Zero Trust) fronting the Worker, §8 — not implemented |
| SOC 2 / ISO 27001 | `soc2.cc7.2` and `iso27001.a5.7` controls seeded in `data.ts`, evaluated continuously via `GET /compliance` (same `controlStatus()` machinery every engine service already has) |

## 11. API

See `services/threatops-api/openapi.yaml` for the full OpenAPI 3.0 spec of
implemented routes (generated by hand against `src/index.ts`, not
speculative — every path in it exists and is covered by `test/index.test.ts`
or `test/data.test.ts`).

## 12. Dashboards (wireframe only — not implemented)

Fourteen views the spec names, and which read routes each would consume:

| Dashboard | Backing route(s) today |
|---|---|
| Threat Overview | `GET /risk-summary`, `GET /findings` |
| Credential Leaks | `GET /findings?category=credential_leak` |
| Dark Web Activity | `GET /findings` filtered by `source.type` (client-side today — no server-side source filter yet) |
| Ransomware Exposure | `GET /findings?category=ransomware_listing` |
| Executive Risk | none — needs an executive-scoped aggregate route |
| Attack Trends | none — needs a time-bucketed aggregate route |
| Top Threat Actors | none — needs a `GROUP BY ai.threat_actor` aggregate route |
| Timeline | `GET /findings` ordered by `created_at` (already default-sorted) |
| MITRE Heatmap | `GET /policies` (`mitre_attack_techniques`) joined against `GET /findings` client-side today |
| Cloud Exposure | `GET /findings?category=cloud_credential_leak` |
| Identity Exposure | `GET /findings?category=iab_listing` |
| Attack Surface | `GET /assets` |
| Global Threat Map | none — needs GeoIP enrichment on findings, not implemented |
| MITRE / Compliance | `GET /compliance` |
| Reputation Mentions | `GET /findings?category=dark_web_mention`, backed by `GET/POST /watchlist` |

## 13. Roadmap

- **MVP (this slice, done)**: DSL engine + 4 gated response workflows, asset
  inventory + watchlist, findings ingest with correlation + risk scoring, six
  automated connectors (GitHub, GitLab, Pastebin, DeHashed, LeakCheck,
  security-blog RSS) on a 6-hourly cron, NVD/CISA-KEV enrichment, Entra ID
  sign-in correlation (on-demand), D1 persistence, 116 passing tests.
- **Phase 2**: `classifyFinding()` AI classifier wired ahead of ingest (to
  replace connectors' current regex/keyword classification with the fuller
  `AIAnalysis` the spec asks for), auto-firing Entra correlation on
  `credential_leak` ingest, more connectors via the `registry.ts` extension
  point (Stack Overflow, Codeberg), SOC Monitor bridge (once its ingest
  schema is verified).
- **Phase 3**: multi-tenant AuthN/RBAC (§8), Cloudflare Queue-backed ingest
  (§9 stage 2), dashboard read routes (§12 gaps), VirusTotal/AbuseIPDB/
  GreyNoise/Shodan enrichment.
- **Phase 4 / Enterprise**: licensed dark-web TI vendor integration, search
  index (§9 stage 3), EDR/SIEM correlation beyond Entra sign-ins (§6),
  executive reporting / advisory generation via the AI Recommendations
  surface (§5).

## 14. Testing strategy

Matches this repo's existing convention (`services/README.md`): `vitest`
against a hand-rolled `FakeD1` (extended in this service to cover `assets`,
`findings`, and `watchlist` tables, not just `audit`), no `workerd`/miniflare
process. 116 tests across `engine.test.ts` (DSL compiler/gate/audit
invariants, identical suite to every other engine service, since `engine.ts`
is a verbatim duplicate), `data.test.ts` (seeded content self-consistency,
extended here with a MITRE-technique-present assertion), `threat-intel.test.ts`
(`matchAssets`/`matchWatchlist`/`scoreRisk`/watchlist CRUD unit coverage —
monotonicity, recency decay, clamping, tier boundaries), `connectors.test.ts`
(all six connectors against a mocked `fetch` — pattern classification,
redaction, two-factor correlation, no-op-without-credentials, best-effort
per-query error isolation, registry behavior), `enrichment.test.ts`
(CVE extraction, KEV caching, NVD parsing, combined enrichment with partial-
failure tolerance), `correlation.test.ts` (Entra native risk detection,
geo-velocity fallback, no-op without credentials, token-failure propagation),
`index.test.ts` (HTTP-level coverage of every route above).

## 15. Observability

Not implemented beyond what Cloudflare Workers provides by default (request
logs, `wrangler tail`). D1 query performance and Worker CPU-time metrics are
visible in the Cloudflare dashboard without additional instrumentation.
Structured application-level logging (e.g. one log line per finding ingest
with tenant/category/tier) and alerting on gate-deny rates or `controlStatus`
drift would be the first additions, reusing Cloudflare Workers Logpush
rather than introducing a new observability stack.

## 16. Disaster recovery

D1 has point-in-time recovery (Cloudflare-managed, up to 30 days) — no
custom backup job exists or is needed for the current data volume. Since the
audit trail (`audit` table) is this codebase's compliance evidence of
record, `controlStatus`'s existing gap/drift detection is itself a form of
DR monitoring: a control silently going to "gap" is the same signal as
"the audit pipeline stopped writing," and already pages `soc-oncall` per
the seeded `drift_detection` config. Cross-region failover is not designed;
D1 read replication (`read_replication` — see the database's creation
metadata) is available but unconfigured.

## 17. Cost estimates

The actual deployment cost is Cloudflare Workers + D1 usage-based pricing —
at this service's current volume (thousands of rows, low request volume)
that's within Cloudflare's free/low tier, effectively single-digit dollars a
month. The spec asks for Azure/AWS/GCP estimates specifically; since this
platform doesn't run on any of them, the honest answer is an **indicative
order-of-magnitude** for what an equivalent *managed* deployment (API +
Postgres/D1-equivalent + a modest ingest queue, no crawler fleet yet — i.e.
matching what's actually built, not the full enterprise vision) would run,
not a quote:

| | Compute (API) | Managed DB | Queue | Rough monthly total |
|---|---|---|---|---|
| Azure | Container Apps / Functions, ~$50–150 | Azure SQL / Cosmos DB (serverless), ~$50–200 | Service Bus, ~$10–30 | **~$110–380** |
| AWS | Lambda + API Gateway, ~$50–150 | RDS Postgres (small) or DynamoDB, ~$60–250 | SQS, ~$5–20 | **~$115–420** |
| GCP | Cloud Run, ~$40–130 | Cloud SQL (small) or Firestore, ~$50–200 | Pub/Sub, ~$5–20 | **~$95–350** |

Adding a real crawler fleet (§9 stage 4) changes this by an order of
magnitude — sustained container/VM spend for Tor circuit management plus
licensed TI vendor fees (typically five to six figures annually per vendor)
dominate at that point, and are vendor-quote-dependent rather than
estimable here.
