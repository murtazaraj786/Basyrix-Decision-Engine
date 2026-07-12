# FOCUS integration in Basyrix FinOps

## Purpose

Basyrix FinOps uses the **FinOps Open Cost and Usage Specification (FOCUS)** as
its provider-neutral cost-and-usage boundary. Cloud-specific exports are adapted
and normalised before policy evaluation so AWS, Azure, GCP, SaaS, AI, and future
technology-cost sources can drive the same decision workflows.

FOCUS is an open specification for uniform technology billing datasets. The
latest public specification is FOCUS 1.4. The Basyrix ingestion profile accepts
declared FOCUS 1.2, 1.3, and 1.4 data and records the declared source version.

Official references:

- https://focus.finops.org/focus-specification/
- https://focus.finops.org/focus-columns/
- https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec
- https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-improved-exports
- https://learn.microsoft.com/cloud-computing/finops/focus/what-is-focus
- https://cloud.google.com/billing/docs/how-to/export-data-bigquery
- https://cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/focus-export

## Product architecture

```text
AWS / Azure / GCP / SaaS billing export
                |
                v
       provider adapter or native FOCUS export
                |
                v
        Basyrix FOCUS ingestion profile
                |
                v
       provider-neutral decision context
                |
                v
      FinOps reason -> policy gate -> action -> audit
```

Provider adapters stop at the FOCUS boundary. Policies and workflows do not
depend on AWS CUR, Azure Cost Management, Google BigQuery, Blob paths, dataset
names, or provider-specific extension columns.

## Implemented code

- `src/focus.ts`
  - Declares supported FOCUS versions: 1.2, 1.3, and 1.4.
  - Validates the Basyrix Cost and Usage ingestion profile.
  - Normalises PascalCase FOCUS columns into a stable decision context.
  - Normalises tags and derives ownership evidence.
  - Calculates list-to-effective discount amount and rate where `ListCost` is
    present.
  - Summarises batches without combining unlike currencies.
- `src/focus-adapters.ts`
  - Azure Cost Management adapter for numeric CSV values and JSON-encoded tags.
  - GCP BigQuery adapter for NUMERIC strings and repeated `x_Tags`, `x_Labels`,
    and `x_ProjectLabels` records.
  - Provider defaults are applied only inside explicit provider routes when the
    source row omits provider metadata.
- `src/data.ts`
  - Adds `governance.finops.focus_cost_ownership_v1`.
  - Adds control `finops.focus.cost_ownership`.
  - Adds workflow `wf-fin-001`, which creates an ownership-remediation ticket
    for material unowned spend after the deterministic policy gate allows it.
- `src/index.ts`
  - Adds generic, Azure, and GCP FOCUS discovery, normalisation, and direct
    evaluation endpoints.

Detailed provider behavior is documented in
[`focus-cloud-adapters.md`](focus-cloud-adapters.md).

## Basyrix ingestion profile

The first profile consumes a deliberately small subset of the FOCUS **Cost and
Usage** dataset needed for governed decisions.

Required:

- `BillingAccountId`
- `BillingCurrency`
- `BilledCost`
- `ChargeCategory`
- `ChargePeriodStart`
- `ChargePeriodEnd`
- `EffectiveCost`
- `ServiceName`

Optional but used when present:

- `BillingAccountName`
- `SubAccountId`, `SubAccountName`
- `ProviderName`, `ServiceProviderName`, `HostProviderName`
- `ServiceCategory`
- `ResourceId`, `ResourceName`, `ResourceType`
- `RegionId`, `RegionName`
- `ListCost`
- `Tags`

The GCP adapter also consumes provider extensions `x_Tags`, `x_Labels`, and
`x_ProjectLabels` before emitting the shared `Tags` object.

This validation profile is **not** a full FOCUS conformance validator. Full
conformance testing belongs at the data-generator/export boundary and should use
the official FOCUS validator and provider conformance reports.

## API

### Discover support

```http
GET /focus
```

Returns supported versions, profile name, provider adapters, routes, and the
conformance boundary.

### Generic FOCUS rows

```http
POST /focus/normalize
POST /focus/evaluate
```

### Azure Cost Management FOCUS rows

```http
POST /focus/azure/normalize
POST /focus/azure/evaluate
```

Azure rows may supply `BilledCost`, `EffectiveCost`, and `ListCost` as numeric
strings and `Tags` as a JSON object string after CSV parsing.

### Google Cloud Billing FOCUS rows

```http
POST /focus/gcp/normalize
POST /focus/gcp/evaluate
```

GCP rows may supply BigQuery NUMERIC values as strings. Ownership metadata is
merged in this precedence order:

1. standard `Tags`;
2. direct `x_Tags`;
3. resource `x_Labels`;
4. `x_ProjectLabels`.

Direct resource metadata therefore wins over inherited or project-level
fallbacks with the same key.

## Example generic request

```json
{
  "focus_version": "1.2",
  "records": [
    {
      "BillingAccountId": "payer-123",
      "SubAccountId": "account-456",
      "BillingCurrency": "USD",
      "BilledCost": 80,
      "EffectiveCost": 80,
      "ListCost": 100,
      "ChargeCategory": "Usage",
      "ChargePeriodStart": "2026-07-01T00:00:00Z",
      "ChargePeriodEnd": "2026-07-02T00:00:00Z",
      "ServiceName": "Compute",
      "ProviderName": "Example Cloud",
      "ResourceId": "resource-123",
      "Tags": {
        "Owner": "platform-team",
        "Environment": "dev"
      }
    }
  ]
}
```

The response contains normalised records and totals grouped by billing currency.
The request limit is 1,000 records to prevent an unbounded Worker request from
becoming a memory-pressure path. Large exports belong in R2, Queues, or
Workflows rather than a single HTTP body.

## Direct evaluation

All three evaluate routes accept one record and an optional policy reference.
The endpoint:

1. adapts provider-specific serialization where applicable;
2. validates and normalises the row;
3. evaluates the deterministic fail-closed policy;
4. writes the decision to the FinOps D1 audit database;
5. returns the normalised context, decision trace, and audit ID.

Default policy:

```text
governance.finops.focus_cost_ownership_v1
```

## First governed workflow

`wf-fin-001` is intentionally non-destructive:

```text
normalised FOCUS cost row
        -> reason about ownership priority
        -> deterministic ownership policy gate
        -> create ownership-remediation ticket
        -> audit evidence
```

The gate allows ticket creation only when:

- `EffectiveCost >= 25`; and
- no recognised ownership tag exists.

The threshold is an initial product default, not a universal FinOps standard. It
must become tenant-configurable before broad production use.

Recognised ownership tag keys are normalised case-insensitively and currently
include owner, cost owner, resource owner, service owner, application owner, and
team variants.

## Currency safety

FOCUS rows retain their billing currency. Batch summaries group totals by
currency and never add unlike currencies together. Currency conversion should
be implemented only when an auditable exchange-rate source, rate timestamp,
source currency, and target currency are supplied.

## Provider export boundaries

### Azure

Azure Cost Management can schedule FOCUS cost-and-usage exports to Azure Storage
as CSV or Parquet with partition manifests. Basyrix currently adapts supplied
rows only. It does not yet authenticate to Blob Storage, discover manifests, or
read partitions.

### GCP

Google Cloud's FOCUS usage-cost export is currently a Preview immutable BigQuery
linked dataset. Google documents FOCUS 1.2 conformance gaps and provider-specific
extension records. Basyrix currently adapts supplied query-result rows only. It
does not yet authenticate to or query BigQuery.

## Tests

- `test/focus.test.ts` covers the shared profile and currency-safe summaries.
- `test/focus-adapters.test.ts` covers Azure and GCP serialization, ownership
  extraction, provider defaults, malformed input, and adapter-labelled batches.
- `test/data.test.ts` covers seeded policy and workflow behavior.

## Next increments

1. Azure Storage manifest/partition connector with customer-owned read access.
2. GCP BigQuery view connector with customer-owned read-only credentials.
3. AWS FOCUS 1.2 S3/Athena connector.
4. R2/Queue-based large-file ingestion and row-level rejection reporting.
5. Tenant-configurable materiality thresholds and ownership-tag aliases.
6. Recommendation datasets for idle resources, rightsizing, and commitment
   purchases, with customer-owned execution adapters.
7. Reconciliation against invoice and billing-period datasets introduced in
   FOCUS 1.4.

No destructive resource action should be added without a policy gate, explicit
customer approval model, customer-owned credentials, rollback design, and audit
evidence.
