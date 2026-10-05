# Plan: Cloud posture (CSPM) and DevSecOps in Basyrix SecOps

Status: **plan, nothing below is built yet** unless a line says "exists". Written 2026-10-05.

Scope, from the request:

1. **Cloud CSPM** feeding SecOps.
2. **Leaked DevOps credentials**: API tokens *and* database credentials.
3. **Threat-intel-powered dependency security** for DevOps and CI/CD.

## 0. Ground rules this plan keeps

These come from `memory.md`. The plan follows them and does not reopen them.

- **SecOps is the wedge.** None of this ships as a standalone CloudOps or AppSec product. Every
  finding becomes input to the existing pipeline: `OperationalSituation` → bounded AI context →
  fail-closed policy gate → human approval → Hyper Automation → audit/compliance evidence.
  "General CloudOps must not delay the SecOps launch" still holds. CSPM here means *security
  posture signals that create or enrich situations*, not a cloud inventory UI.
- **AI reasons, policy authorises.** Nothing here auto-remediates a cloud resource, rotates a
  credential or blocks a pipeline unless a deterministic policy allows it. Destructive changes
  also need approval.
- **Tenant isolation on every row.** `tenant_id` goes into the store query (see `docs/auth.md`,
  Tenancy). Every new table is added to the workspace-deletion purge (§6).
- **Read-only, short-lived access to customer systems.** Use federated identity (OIDC / workload
  identity), not long-lived keys pasted into settings. Where a key can't be avoided, it lives in
  `tenant_settings` and gets the same masking and rotation treatment that BYOK keys are owed.
- **Say what's built.** READMEs and the UI label anything not built as not built.

## 1. What exists today (verified in this repo)

| Capability | Where | State |
|---|---|---|
| Public-code secret scanning (GitHub, GitLab, Pastebin) | `services/threatops-api/src/connectors/*-secret-scan.ts` | Exists. Scheduled, tenant-scoped to `github_org` and similar assets |
| Secret patterns | `threatops-api/src/connectors/secret-patterns.ts` | Exists, **6 patterns only**: AWS key id, private key block, GitHub PAT, Slack, Azure storage hint, generic JWT. **No database credential patterns** |
| Breach-index lookups | `dehashed-scan.ts`, `leakcheck-scan.ts` | Exists (employee credentials, not machine secrets) |
| CVE enrichment | `threatops-api/src/enrichment/{nvd,cisa-kev,cve-enrichment}.ts` | Exists: NVD + CISA KEV lookups |
| Leak → Entra sign-in correlation | `threatops-api/src/correlation/entra-signin.ts` | Exists, on-demand only |
| Feed indicators (URLhaus/ThreatFox, MISP) | `secops/soc-monitor/worker/src/feeds.ts` | Exists, shared `system` tenant |
| Situations, bridge to decision engine | `secops/soc-monitor/worker/src/situations.ts`, `situation-bridge.ts` | Exists |
| Cloud posture, IaC, CI/CD posture, SBOM/dependency TI | none | **Not built** |

## 2. Target architecture

```mermaid
flowchart LR
  subgraph Sources
    AZ[Azure: Resource Graph, Defender for Cloud, Policy]
    AWS[AWS: Security Hub, Config, IAM Access Analyzer]
    GCP[GCP: Security Command Center, Asset Inventory]
    GH[GitHub / GitLab / Azure DevOps: repos, Actions, audit log]
    CI[CI step: basyrix-scan action, SBOM + secrets + IaC]
    TI[TI: OSV, GHSA, CISA KEV, EPSS, OpenSSF malicious-packages, ThreatFox/MISP]
  end
  subgraph posture-api [new Worker: services/posture-api]
    CON[Connectors, read-only]
    NORM[Normalise → PostureFinding]
    RULES[Rule packs: CIS, Basyrix toxic combos]
  end
  subgraph threatops-api [existing, extended]
    SEC[Secret patterns + DB credential detectors]
    DEP[Dependency TI scorer]
  end
  Sources --> CON --> NORM --> RULES
  CI --> SEC & DEP
  GH --> SEC
  TI --> DEP
  RULES & SEC & DEP -->|/ingest, correlation_id| SIT[SecOps portal: OperationalSituation]
  SIT --> AI[Bounded AI summary + next action] --> GATE[Fail-closed policy] --> APPR[Approval] --> HA[Hyper Automation: ticket / PR / rotate / quarantine] --> AUD[Audit + compliance evidence]
```

Placement:

- **`services/posture-api`** (new Worker with its own D1 `basyrix-posture`). Follows the
  "independent engines" pattern. There is no shared engine runtime, so it gets its own copy of
  `src/engine.ts` (DSL compile, gate, audit), taken from `secops-api`. It inherits the same
  obligation every engine has to keep that copy in step by hand. Auth uses the shared
  `services/shared/auth` guards on a new `posture` surface. Owns cloud connectors, posture
  findings and the cloud asset graph.
- **`services/threatops-api`** (extended). Keeps everything about *leaked secrets* and
  *threat intel*, because the connectors, redaction and scoring are already there. Adds database
  credential detectors and the dependency TI scorer.
- **CI entry point**: a `basyrix-scan` GitHub Action (later a GitLab component and an Azure
  DevOps task). It runs in the customer's pipeline and uploads only redacted findings plus the
  SBOM. Raw secrets never leave the runner.

### Normalised finding (shared shape)

```ts
interface PostureFinding {
  id: string; tenant_id: string; correlation_id?: string; // sit-… once grouped
  domain: "cloud" | "iac" | "pipeline" | "secret" | "dependency";
  provider: "azure" | "aws" | "gcp" | "github" | "gitlab" | "ado" | "ci";
  resource: { kind: string; id: string; account: string; region?: string; tags?: Record<string, string> };
  rule: { id: string; source: "cis" | "vendor" | "basyrix"; version: string; control_refs: string[] };
  severity: "info" | "low" | "medium" | "high" | "critical";
  exposure: { internet_facing: boolean; data_sensitivity?: "low" | "pii" | "regulated"; identity_blast_radius?: number };
  ti?: { kev?: boolean; epss?: number; malicious?: boolean; actor_refs?: string[]; indicator_ids?: string[] };
  evidence: { observed_at: string; raw_ref: string; redacted: true };
  status: "open" | "suppressed" | "resolved"; first_seen: string; last_seen: string;
}
```

Severity is **computed, not copied** from the vendor:
`base(rule) × exposure × TI`. A public storage account holding PII with a KEV-listed
dependency on the attached app outranks a hundred missing-tag findings. This is what makes it
alert-fatigue relief rather than another findings firehose.

## 3. Workstream A: Cloud CSPM

**Connect (read-only, federated):**

| Cloud | Identity | Minimum permissions | Primary sources |
|---|---|---|---|
| Azure | Entra app + federated credential (Workers OIDC → workload identity federation) | `Reader`, `Security Reader` at management-group scope | Resource Graph (KQL inventory), Defender for Cloud assessments/alerts, Azure Policy compliance |
| AWS | IAM role trusting an OIDC provider, `sts:AssumeRoleWithWebIdentity`. Tenants are isolated by trust-policy conditions on the token's `aud` and `sub` claims, one subject per tenant. (`ExternalId` belongs to `AssumeRole` and doesn't apply to web-identity federation.) | `SecurityAudit`, `ViewOnlyAccess` | Security Hub (ASFF), Config, IAM Access Analyzer, CloudTrail lookups for context |
| GCP | Workload Identity Federation | `roles/securitycenter.findingsViewer`, `roles/cloudasset.viewer` | SCC findings, Cloud Asset Inventory |

Native findings (Defender, Security Hub, SCC) come in first, because customers already pay for
them. First-party rules are added only where native tools are weak or noisy.

**Basyrix rule packs (first-party):**

1. **Toxic combinations**, the differentiator. Each one joins several weak signals into one
   situation:
   - an internet-exposed compute resource, plus a managed identity with write on secrets or
     storage, plus a critical or KEV vulnerability on its image;
   - a public bucket or blob container, plus PII or regulated-data tags or Purview labels;
   - a leaked credential (workstream B) whose principal still has active keys and recent use in
     CloudTrail or sign-in logs.
2. **Identity posture**: stale privileged service principals, keys older than 90 days, wildcard
   trust policies, cross-tenant consent grants.
3. **CIS benchmark subset** (Azure, AWS, GCP Foundations), mapped to `control_refs` so the
   existing compliance view gets the evidence automatically.

**Into SecOps:** posture findings group into situations using the existing deterministic matcher.
The shared entity is the cloud resource id or principal id, added to `linked_records` kinds as
`cloud_resource` and `principal`. The AI context packet gets the resource, exposure path and TI.
The policy decides between ticket, PR or remediation workflow. Remediation is **PR-first**: a
Terraform/Bicep fix opened against the customer's IaC repo. Direct API changes need approval and
start limited to reversible actions such as removing a public ACL or disabling a key. Deletes are
never automatic.

**Drift and IaC:** scan Terraform, Bicep, ARM, CloudFormation and K8s manifests in CI (Checkov or
KICS rules run inside `basyrix-scan`). Then link each IaC finding to the runtime resource by
resource-id or tag, so "fixed in code, still open in cloud" is visible.

## 4. Workstream B: Leaked DevOps credentials (API **and** database)

**Detection surfaces:**

| Surface | How | State |
|---|---|---|
| Public code and pastes | existing threatops connectors | exists; extend patterns |
| Customer's private repos (full history) | GitHub App or GitLab/ADO token, read-only; scheduled history scan plus push webhook | new |
| CI logs and artifacts | `basyrix-scan` step plus GitHub Actions log fetch for failed and masked-secret leaks | new |
| Container images and IaC state | layer scan in CI; `terraform.tfstate` in repos or public buckets (from CSPM) | new |
| Collaboration (Slack/Teams/Confluence) | later; same detectors, customer-granted read scopes | phase 4 |

**New detectors.** These are added to `secret-patterns.ts`, each with entropy and context checks
plus a confirming regex, consistent with what exists:

- **Database connection URIs**: `postgres(ql)://`, `mysql://`, `mariadb://`,
  `mongodb(+srv)://`, `redis(s)://`, `amqp(s)://`, `mssql://`, `clickhouse://` with an inline
  `user:password@`. Placeholder passwords (`password`, `changeme`, `${…}`, `<…>`, `****`) are
  rejected.
- **ADO.NET / ODBC / JDBC strings**: `Server=…;User Id=…;Password=…`, `Data Source=…;Pwd=…`,
  `jdbc:<driver>://…?…password=…`, `AccountKey=` (Azure Storage / Cosmos DB),
  `SharedAccessKey=` (Service Bus / Event Hub).
- **Managed-DB and data-platform tokens**: Supabase `service_role` JWT (decoded role claim),
  PlanetScale `pscale_pw_`, Neon, Snowflake key-pair/private-key + account, Databricks `dapi…`,
  MongoDB Atlas API keys, Firebase service-account JSON (`"type": "service_account"`).
- **Env and config files**: `DB_PASSWORD=`, `DATABASE_URL=`, `SPRING_DATASOURCE_PASSWORD`,
  `PGPASSWORD`, `.pgpass`, `my.cnf [client] password`, `wp-config.php DB_PASSWORD`, Django
  `settings.py DATABASES` blocks, `appsettings.json ConnectionStrings`.
- **Cloud and CI tokens beyond today's six**: AWS secret key (paired with its key id),
  GCP SA JSON, Azure client secrets (`~` pattern plus app-id proximity), GitLab `glpat-`,
  npm `npm_`, PyPI `pypi-`, Docker Hub `dckr_pat_`, HashiCorp Vault `hvs.`, Terraform Cloud,
  Stripe `sk_live_`, Twilio, SendGrid, Anthropic and OpenAI keys.

**Validation is risk-tiered.** This is a security decision and must not be skipped:

- API tokens with a **read-only whoami endpoint** (GitHub `/user`, AWS `sts:GetCallerIdentity`,
  Slack `auth.test`) may be liveness-checked automatically. Only the result is recorded; the key is
  never stored.
- **Database credentials are never auto-validated by logging in.** Connecting to a customer's
  database with a leaked password is intrusive, can trip lockouts, and may be unlawful without
  authorisation. What we do instead: resolve the host (public vs private IP range, cloud provider
  owner), check exposure from CSPM data (is that RDS/Azure SQL/Cloud SQL instance publicly
  reachable?), and match the host to the tenant's cloud assets. A "would you like us to verify"
  step needs explicit approval through the policy gate.
- Every finding stores **only a redacted value plus a salted fingerprint** (HMAC with a per-tenant
  key), so the same secret seen in five places dedupes into one situation without us holding it.

**Response workflow** (new Hyper Automation template `devops.credential_leak_v1`):
fingerprint dedupe → owner lookup (CODEOWNERS, commit author, cloud principal tags) → AI summary
with blast radius (what can this principal or DB user reach, from CSPM) → policy:

- `public exposure AND live` → page on-call, open rotation ticket, **propose** rotation;
- `cloud key AND live` → approval-gated disable (AWS `UpdateAccessKey Inactive`, Entra secret
  removal);
- `database credential` → rotation task for the DB owner, plus a CSPM check of network
  exposure and the DB audit logs (pgaudit, Azure SQL auditing, CloudTrail RDS) for logins from
  unexpected IPs since first-seen;
- every path: purge-from-history guidance and a PR adding the pattern to the repo's
  pre-commit config.

It correlates with the existing `entra-signin.ts`, and with ThreatFox/MISP indicators when the
login IPs match known infrastructure.

## 5. Workstream C: TI-powered dependency security (DevOps and CI/CD)

The aim is to answer "is this dependency being exploited or weaponised *now*?", not only "does
it have a CVE?".

**Inputs:** SBOMs (CycloneDX/SPDX) produced by `basyrix-scan` (Syft) or uploaded, plus
lockfiles parsed directly (npm/pnpm/yarn, pip/poetry/uv, Maven/Gradle, Go, Cargo, NuGet,
Composer) and container image layers.

**Intelligence joined per package@version:**

| Signal | Source | Use |
|---|---|---|
| Known vulns | OSV.dev (aggregates GHSA, PyPI, Go, RustSec…), NVD (exists) | baseline |
| Exploited in the wild | CISA KEV (exists), vendor TI feed | hard gate |
| Exploit likelihood | FIRST EPSS (daily) | prioritisation |
| **Malicious packages** | OSV `MAL-` advisories (OpenSSF malicious-packages), GHSA malware | hard gate, IR situation |
| Typosquat / dependency confusion | name-distance to the tenant's internal package names and to the top-N registry packages; internal names that resolve on public registries | gate plus alert |
| Supply-chain hygiene | OpenSSF Scorecard, provenance/attestations (npm provenance, Sigstore), maintainer change, install scripts, version published < 72h ago | risk factor |
| Live IOC overlap | package-contacted domains and hashes vs ThreatFox/URLhaus/MISP (exists in soc-monitor) | escalates to incident |
| Reachability (phase 3) | import/call-graph check of whether the vulnerable symbol is used | de-prioritise noise |

**Score:** `KEV or malicious → critical, blocks`. Otherwise
`CVSS-adjusted × EPSS × exposure(internet-facing service from CSPM) × reachability`. The CSPM
join is the point. The same CVE on an internal batch job and on an internet-facing API with a
privileged managed identity must not score the same.

**CI/CD enforcement:** policies are written in the existing DSL and evaluated by the decision
engine. There is no second policy language.

- `basyrix-scan` posts SBOM plus findings to `POST /devsecops/scans`. The engine returns
  `pass | warn | block` with rationale and an audit id. The Action sets the check status and
  comments on the PR.
- Default policy: block on malicious, KEV or a critical secret. Warn on EPSS ≥ 0.1 or a high
  severity reachable vuln. Break-glass override needs approval and is audited.
- **Pipeline posture checks**, run against the workflow files themselves. This repo already
  applies the first two to itself:
  - unpinned third-party actions (tag rather than SHA);
  - missing or `write-all` `GITHUB_TOKEN` permissions;
  - `pull_request_target` combined with a checkout of PR head;
  - long-lived cloud keys in repo secrets where OIDC is available;
  - self-hosted runners on public repos;
  - script injection via `${{ github.event.* }}` in `run:`.
- **Continuous**: a new KEV, `MAL-` or EPSS spike re-scores every stored SBOM. When a component
  turns critical after the fact, a situation opens with the list of affected repos, images and
  running workloads (via CSPM). This is the zero-day path, and it is where most of the value is.

## 6. Cross-cutting

- **Auth surfaces:** add `posture` and `devsecops` to `services/shared/auth/permissions.ts`.
  `soc` gets read. `customer` and `tenant_admin` get write. CI uses an **API key scoped to
  `devsecops:execute`** (the finer-action mechanism already exists), so a pipeline can submit
  scans but cannot edit policy.
- **Secrets we hold:** cloud connector config goes in `tenant_settings` under a `connectors` key.
  Federated identity is preferred, so most entries are role ARNs or app ids rather than secrets.
  Any real secret is masked in `GET /settings`, write-only, and rotation-dated. This is the same
  debt as the BYOK masking follow-up and should be fixed once for both.
- **Workspace deletion:** `tenant_deletions` (added 2026-10-05, see `docs/auth.md`) is the purge
  queue. posture-api and threatops-api each expose an admin-only
  `DELETE /internal/tenants/:id/data`. A scheduled job in auth-api calls them through service
  bindings and stamps `downstream_purged_at` only when every service confirms. The same job
  should also be wired to the existing secops-api, council-api, automations-api and SecOps portal
  stores, which today rely on tenant ids becoming unreachable rather than being purged.
- **Metrics** (extend `GET /metrics/relief`): posture findings received vs situations created,
  leaked credentials with time-to-rotate, builds blocked vs overridden, KEV/malicious exposure
  window (first-seen to fixed).
- **Compliance mapping:** `control_refs` carry CIS, ISO 27001 A.8, SOC 2 CC6/CC7 and NIST
  800-53 IDs, and feed the existing compliance-control evaluation.

## 7. Phases and exit criteria

| Phase | Deliverable | Exit criteria |
|---|---|---|
| **1. Credentials** (2–3 wks) | DB/cloud/CI detectors in `secret-patterns.ts` with tests (true positive and placeholder negatives per pattern); private-repo history scan via GitHub App; fingerprint dedupe; `devops.credential_leak_v1` workflow; situation grouping on fingerprint | Seeded test repo: every planted secret found, zero placeholder false positives, one situation per secret across N locations, DB creds never auto-validated (test asserts no outbound DB connect) |
| **2. Dependency TI + CI gate** (3 wks) | `basyrix-scan` Action (Syft SBOM, secrets, pipeline posture); `POST /devsecops/scans`; OSV/EPSS/KEV/`MAL-` joins; DSL gate; nightly re-score of stored SBOMs | Known-malicious and KEV fixtures block; override path audited; a KEV added to a stored component opens a situation with no rescan |
| **3. Cloud CSPM** (4 wks) | `services/posture-api` with Azure first (Resource Graph plus Defender), then AWS (Security Hub/Config); federated auth; toxic-combination rules; situation linking; PR-first remediation | Read-only proven (role has no write); a demo tenant shows exposed-resource + leaked-key + KEV collapsing into one situation; posture rows purged on workspace deletion |
| **4. Depth** | GCP; IaC↔runtime drift; reachability; Slack/Teams/Confluence secret scanning; GitLab/ADO CI parity | Per-connector live verification recorded in README |

Order rationale: credential leaks are already a MVP 1 golden-path input ("leaked credential") and
reuse built connectors. Dependency TI reuses KEV/NVD. CSPM is the largest new surface and benefits
from both being in place first, because the toxic combinations need them.

## 8. Risks and non-goals

- **Not** a CNAPP replacement (Wiz, Prisma, Defender CSPM). We ingest those and add correlation,
  TI and governed response.
- **No agent** in customer workloads in these phases. Runtime/CWPP signals come from the
  customer's existing EDR or Defender for Servers.
- **No intrusive validation** of database credentials, and no auto-delete of cloud resources.
- Rate limits and cost: Resource Graph, Security Hub and OSV have quotas. Each connector records
  sync state the way `feed_sync_state` does today, and backs off.
- False-positive budget for secrets: every new pattern ships with negative fixtures. A
  pattern that floods triage gets disabled per tenant, not globally ignored.
