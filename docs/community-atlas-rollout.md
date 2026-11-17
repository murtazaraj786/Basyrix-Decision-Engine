# Connections, community and Atlas rollout

This branch adds customer connection management, public community publishing and paid Atlas
Azure deployment to the existing SecOps data Worker. It does not create a separate database or
execute code downloaded from the marketplace.

## Product and commercial scope

- Public: 100 curated integration recipes, community releases and creator pages.
- Approved accounts with Atlas write access: generation/download, profiles, drafts, public/private
  releases, forks, favourites and reports.
- Paid Atlas (`atlas_pro`) and existing paid enterprise/customer roles: customer Azure connection,
  Sentinel ARM validation/what-if, explicit deployment confirmation and recorded status.
- Enterprise SecOps roles: polling connectors and scoped webhook sources. Installation pins a
  content version/digest; it is not a workflow executor or automatic response authorization.

`atlas_pro` is admin-granted in account management, never self-assigned at signup. This change uses
existing entitlement roles; it does not introduce payment checkout or infer payment from a browser flag.

## Catalog coverage

| Connection | Implemented path | Customer setup / limits |
| --- | --- | --- |
| Entra | Graph sign-in polling | AuditLog.Read.All, admin consent and source licensing |
| Microsoft 365 | Management Activity API, paged content | ActivityFeed.Read; explicitly start the chosen subscription |
| Defender | Graph alerts_v2 | SecurityAlert.Read.All and source licensing |
| Azure Sentinel | ARM deployment | Customer app with scoped Sentinel and resource deployment permissions |
| AWS | CloudTrail LookupEvents | Commercial regions, management-event lookup only; no S3/data-event importer |
| GCP | Logging entries:list | Service account, logging.read and project access |
| Mimecast | Legacy SIEM API / JSON stream | Enhanced Logging, application/access keys; API2 OAuth is not implemented |
| Okta | System Log | Canonical tenant domain, SSWS token and source permission |
| Custom / other recipes | Webhook + external collector SDK | Source-side forwarding or externally hosted collector required |

The catalog labels built-in, webhook, content and SDK recipes. Curated guidance is not live provider
certification. No real customer credentials or live vendor validation were used for implementation.
Initial polling starts near the current time (five minutes); it is not a historical backfill service.
Late provider delivery outside that window can be missed. Polling is bounded to ten due connections
per cron pass and 100 events per page. Provider quotas, high-volume estates and historic imports need
separate capacity work. The existing 10,000 events/day/tenant budget still applies, including retries.

## Trust and deployment boundaries

All backend decisions are Rust. A small workerd adapter calls fetch and native Web Crypto for
AES-GCM, provider MAC/signature protocols and entropy. `HUB_SEAL_KEY` is a 256-bit Worker secret.
Credential AAD includes tenant, owner, connection and revision; API responses never return saved
credentials. A previous key can be supplied during a deliberate migration, not as a bypass.

Production deployment provisions the seal key once, refusing a new key if encrypted connection rows
already exist without one. Operators must escrow the key through their approved recovery process
and keep it out of Git, logs and chat. Restoring a lost key is required; generating a replacement
cannot recover old credentials. Rotate provider credentials through the UI, test, then resume.

Collector requests use fixed provider hosts, no redirects, a 15-second timeout and 2 MiB response
cap. Pagination URLs are checked against provider/target scope. Ingestion precedes checkpoint
advance. Stable IDs deduplicate retries. Leases prevent concurrent normal collection and every run
rechecks the owner's current status, tenant and entitlement. Webhook tokens are one-time shown,
hashed server-side and independently revocable. Collectors must minimize personal data at source.

Atlas deploys scheduled Sentinel rules only. It reconstructs the target from the tested connection,
removes arbitrary template resources and parameters, escapes ARM string expressions and forces
rules disabled. The template digest binds connection ID/revision and subscription/resource group.
Azure validate and what-if must finish before confirmation. Confirmations expire in 15 minutes and
are consumed atomically. A network uncertainty is reconciled using the deterministic Azure deployment
name; Atlas does not automatically replay submission. Downloaded ARM files contain no credentials.

No Azure resources are deployed by CI or browser tests. Customer admin consent, Azure RBAC and live
provider checks remain prerequisites. Windows signing/live response and full EDR coverage are separate
release gates; this rollout does not certify them. The local log query engine remains a documented
KQL subset and D1 pilot, not Microsoft Kusto or an enterprise-scale data lake.

## Validation and release status

Local Rust integration tests, Web Crypto interoperability tests, SDK delivery tests, Atlas build and
marketing lint/build/render checks cover the implementation. Browser/layout evidence and final CI
must be reviewed on the PR before release. The temporary workspace archive workflow is removed.

The merged CI release is healthy, but repository dependency audit reports the newly reviewed
picomatch ReDoS advisory GHSA-fc5q-39xc-vjpf. As checked on 17 November 2026, the registry's latest
version is 4.0.7 and the advisory lists no patched release. No audit gate was weakened and no fabricated
version override was added. Track and validate the upstream fix before calling security CI green.

## Provider documentation

- Microsoft Graph: https://learn.microsoft.com/graph/api/signin-list and https://learn.microsoft.com/graph/api/security-list-alerts_v2
- Microsoft 365: https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-reference
- Azure validate / what-if: https://learn.microsoft.com/rest/api/resources/deployments/validate and https://learn.microsoft.com/rest/api/resources/deployments/what-if
- AWS: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html
- GCP: https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list
- Mimecast: https://integrations.mimecast.com/documentation/endpoint-reference/logs-and-statistics/get-siem-logs/
- Okta: https://developer.okta.com/docs/reference/api/system-log/
