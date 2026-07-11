# FOCUS integration in Basyrix FinOps

## Purpose

Basyrix FinOps uses the **FinOps Open Cost and Usage Specification (FOCUS)** as
its provider-neutral cost-and-usage boundary. Cloud-specific exports are
normalised before policy evaluation so AWS, Azure, GCP, SaaS, AI, and future
technology-cost sources can drive the same decision workflows.

FOCUS is an open specification for uniform technology billing datasets. The
latest public specification is FOCUS 1.4, ratified on 2026-06-04. AWS currently
publishes a FOCUS 1.2 export, so the Basyrix ingestion profile accepts FOCUS
1.2, 1.3, and 1.4 while always recording the declared source version.

Official references:

- https://focus.finops.org/focus-specification/
- https://focus.finops.org/focus-columns/
- https://focus.finops.org/get-started/aws/
- https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec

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

Provider adapters must stop at the FOCUS boundary. Policies and workflows must
not depend on AWS CUR, Azure Cost Management, or GCP billing column names.

## Implemented code

- `src/focus.ts`
  - Declares supported FOCUS versions: 1.2, 1.3, and 1.4.
  - Validates the Basyrix Cost and Usage ingestion profile.
  - Normalises PascalCase FOCUS columns into a stable decision context.
  - Normalises tags and derives ownership evidence.
  - Calculates list-to-effective discount amount and rate where `ListCost` is
    present.
  - Summarises batches without combining unlike currencies.
- `src/data.ts`
  - Adds `governance.finops.focus_cost_ownership_v1`.
  - Adds control `finops.focus.cost_ownership`.
  - Adds workflow `wf-fin-001`, which creates an ownership-remediation ticket
    for material unowned spend after the deterministic policy gate allows it.
- `src/index.ts`
  - Adds FOCUS discovery, normalisation, and direct evaluation endpoints.

## Basyrix ingestion profile

The first profile consumes a deliberately small subset of the FOCUS **Cost and
Usage** dataset needed for governed decisions:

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
- `ServiceProviderName`, `HostProviderName`
- `ServiceCategory`
- `ResourceId`, `ResourceName`, `ResourceType`
- `RegionId`, `RegionName`
- `ListCost`
- `Tags`

This validation profile is **not** a full FOCUS conformance validator. Full
conformance testing belongs at the data-generator/export boundary and should use
the official FOCUS validator and provider conformance reports.

## API

### Discover support

```http
GET /focus
```

Returns supported versions, profile name, routes, and the conformance boundary.

### Normalise a batch

```http
POST /focus/normalize
Content-Type: application/json
```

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
      "ServiceName": "Amazon Elastic Compute Cloud",
      "ServiceProviderName": "AWS",
      "ResourceId": "i-0123456789abcdef0",
      "ResourceType": "EC2 Instance",
      "RegionId": "eu-west-2",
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
becoming a memory-pressure path. Large exports should later be ingested through
R2, Queues, or Workflows rather than a single HTTP body.

### Normalise and evaluate one row

```http
POST /focus/evaluate
Content-Type: application/json
```

```json
{
  "focus_version": "1.2",
  "policy_ref": "governance.finops.focus_cost_ownership_v1",
  "record": {
    "BillingAccountId": "payer-123",
    "BillingCurrency": "USD",
    "BilledCost": 125,
    "EffectiveCost": 125,
    "ChargeCategory": "Usage",
    "ChargePeriodStart": "2026-07-01T00:00:00Z",
    "ChargePeriodEnd": "2026-07-02T00:00:00Z",
    "ServiceName": "Amazon Elastic Compute Cloud",
    "ServiceProviderName": "AWS",
    "ResourceId": "i-unowned",
    "Tags": {
      "Environment": "dev"
    }
  }
}
```

The endpoint normalises the record, evaluates the fail-closed policy, writes the
decision to the FinOps D1 audit database, and returns the normalised context,
decision trace, and audit ID.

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

- `EffectiveCost >= 25`, and
- no recognised ownership tag exists.

The threshold is an initial product default, not a universal FinOps standard. It
must become tenant-configurable before broad production use.

Recognised ownership tag keys are normalised case-insensitively and currently
include owner, cost owner, resource owner, service owner, application owner, and
team variants.

## Currency safety

FOCUS rows retain their billing currency. Batch summaries group totals by
currency and never add unlike currencies together. Currency conversion should be
implemented only when an auditable exchange-rate source, rate timestamp, source
currency, and target currency are supplied.

## Next increments

1. AWS FOCUS 1.2 export ingestion from customer-owned S3/Athena.
2. Azure and GCP adapters that emit the same ingestion profile.
3. R2/Queue-based large-file ingestion and row-level rejection reporting.
4. Tenant-configurable materiality thresholds and ownership-tag aliases.
5. Recommendation datasets for idle resources, rightsizing, and commitment
   purchases, with customer-owned execution adapters.
6. Reconciliation against invoice and billing-period datasets introduced in
   FOCUS 1.4.

No destructive resource action should be added without a policy gate, explicit
customer approval model, customer-owned credentials, rollback design, and audit
evidence.
