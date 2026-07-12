# Azure and GCP FOCUS adapters

## Purpose

Basyrix FinOps keeps cloud-specific transport and serialization quirks outside
its policy layer. Azure Cost Management and Google Cloud Billing both provide
FOCUS-shaped exports, but their delivery formats require small adaptations
before the shared `normalizeFocusRecord` path can evaluate them.

```text
Azure Cost Management export ─┐
                              ├─> provider adapter -> Basyrix FOCUS profile
GCP BigQuery FOCUS export ────┘                         |
                                                        v
                                             cloud-neutral policies
```

Policies must only reference the normalized `trigger.focus.*` context. They must
not depend on Azure CSV columns, BigQuery extension records, Blob paths, dataset
names, or provider credentials.

## Official provider references

Azure:

- https://learn.microsoft.com/azure/cost-management-billing/costs/tutorial-improved-exports
- https://learn.microsoft.com/cloud-computing/finops/focus/what-is-focus

Google Cloud:

- https://cloud.google.com/billing/docs/how-to/export-data-bigquery
- https://cloud.google.com/billing/docs/how-to/export-data-bigquery-tables/focus-export

FOCUS:

- https://focus.finops.org/focus-specification/

## Azure Cost Management adapter

### Source model

Azure Cost Management can schedule Cost and usage details (FOCUS) exports to an
Azure Storage account. The export can use CSV or Parquet, supports partitioned
files, and includes a manifest for each run.

### Implemented adaptation

`normalizeAzureFocusRecord` and `normalizeAzureFocusBatch`:

- accept already-parsed Azure FOCUS rows;
- coerce `BilledCost`, `EffectiveCost`, and `ListCost` from finite numeric
  strings, which is common after CSV parsing;
- accept `Tags` as either an object or a JSON-encoded object string;
- preserve an explicit `ProviderName`, `ServiceProviderName`, or
  `HostProviderName` when supplied;
- use `Microsoft Azure` as the source provider only when the provider-specific
  route establishes Azure as the source and the row omits provider metadata;
- pass the adapted row through the same strict Basyrix FOCUS profile used by
  every other provider.

### Routes

```http
POST /focus/azure/normalize
POST /focus/azure/evaluate
```

Example:

```json
{
  "focus_version": "1.2",
  "records": [
    {
      "BillingAccountId": "billing-profile-123",
      "SubAccountId": "subscription-456",
      "BillingCurrency": "GBP",
      "BilledCost": "91.25",
      "EffectiveCost": "84.10",
      "ListCost": "100.00",
      "ChargeCategory": "Usage",
      "ChargePeriodStart": "2026-07-01T00:00:00Z",
      "ChargePeriodEnd": "2026-07-02T00:00:00Z",
      "ServiceName": "Virtual Machines",
      "ProviderName": "Microsoft",
      "ResourceId": "/subscriptions/456/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
      "Tags": "{\"Owner\":\"cloud-platform\",\"Environment\":\"prod\"}"
    }
  ]
}
```

### Not yet implemented

- Azure Blob authentication or download;
- manifest discovery and partition fan-in;
- CSV or Parquet decoding inside the Worker;
- scheduled ingestion;
- Azure Cost Management export creation;
- storage of Azure credentials.

These belong in an asynchronous connector using customer-owned access, R2,
Queues, or Workflows rather than the bounded HTTP request path.

## Google Cloud Billing adapter

### Source model

Google Cloud's FOCUS usage cost export is currently a Preview feature delivered
through an immutable linked BigQuery dataset. Google documents FOCUS 1.2 fields
and conformance gaps. The export may represent BigQuery `NUMERIC` values as
strings in JSON clients and exposes ownership metadata through provider-specific
repeated records because the standard `Tags` column is not currently supported.

Google's documented dataset and table patterns are:

```text
gcp_billing_immutable_<BILLING_ACCOUNT_ID>_<LOCATION>
gcp_billing_export_focus_<BILLING_ACCOUNT_ID>
```

### Implemented adaptation

`normalizeGcpFocusRecord` and `normalizeGcpFocusBatch`:

- coerce `BilledCost`, `EffectiveCost`, and `ListCost` from finite numeric
  strings;
- preserve `ProviderName` when supplied and otherwise use `Google Cloud` for the
  provider-specific route;
- convert repeated key/value records from `x_Tags`, `x_Labels`, and
  `x_ProjectLabels` into the shared FOCUS `Tags` object;
- apply precedence in this order: standard `Tags`, direct `x_Tags`, resource
  `x_Labels`, then `x_ProjectLabels`;
- accept both `Key`/`Value` and `key`/`value` JSON representations;
- reject malformed repeated-record shapes rather than silently dropping them;
- pass the result through the same strict Basyrix FOCUS profile and policies.

### Routes

```http
POST /focus/gcp/normalize
POST /focus/gcp/evaluate
```

Example:

```json
{
  "focus_version": "1.2",
  "records": [
    {
      "BillingAccountId": "010101-F0FFF0-61C528",
      "SubAccountId": "project-123",
      "BillingCurrency": "USD",
      "BilledCost": "42.75",
      "EffectiveCost": "39.50",
      "ListCost": "50.00",
      "ChargeCategory": "Usage",
      "ChargePeriodStart": "2026-07-01T00:00:00Z",
      "ChargePeriodEnd": "2026-07-02T00:00:00Z",
      "ServiceName": "Compute Engine",
      "ProviderName": "Google Cloud",
      "ResourceId": "//compute.googleapis.com/projects/project-123/zones/europe-west2-a/instances/vm1",
      "x_Tags": [
        { "Key": "Owner", "Value": "gcp-platform", "x_Inherited": false }
      ],
      "x_Labels": [
        { "Key": "environment", "Value": "production" }
      ]
    }
  ]
}
```

### Not yet implemented

- BigQuery authentication or SQL execution;
- linked-dataset discovery;
- pagination or scheduled ingestion;
- copying data for retention beyond Google's FOCUS export TTL;
- GKE cost-allocation setup;
- storage of Google Cloud credentials.

A future connector should query a customer-controlled view rather than bind
Basyrix policies directly to the provider's changing table schema.

## Shared safety and validation

Both adapters preserve the existing FinOps safety posture:

- maximum 1,000 rows per synchronous request;
- no mixing of unlike currencies;
- unsupported FOCUS versions fail validation;
- missing required fields fail validation;
- malformed tags or numeric values fail validation;
- policy evaluation remains fail-closed;
- evaluated decisions are written to the FinOps D1 audit trail;
- no resource stop, deletion, resize, or commitment purchase is executed.

## Tests

`test/focus-adapters.test.ts` covers:

- Azure numeric-string coercion;
- Azure JSON tag parsing and malformed JSON rejection;
- GCP BigQuery numeric-string coercion;
- GCP repeated tag and label records;
- ownership precedence between resource and project labels;
- malformed repeated-record rejection;
- provider-labelled, currency-safe batches;
- unowned-record counting.

## Next connector increments

1. Azure Storage manifest and partition reader using customer-owned read access.
2. GCP BigQuery view connector using customer-owned read-only credentials.
3. AWS S3/Athena FOCUS 1.2 connector.
4. Queue/R2 ingestion for large exports and row-level rejection reports.
5. Connector health, cursor, freshness, and reconciliation audit records.
6. Tenant-configurable ownership aliases and materiality thresholds.
