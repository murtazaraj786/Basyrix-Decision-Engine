# SOC Monitor Integration Contract

This document defines how the sandbox triage app publishes cases to your main SOC Monitor platform.

## Endpoint

- Local defaults:
  - UI: `http://localhost:5173`
  - API: `http://127.0.0.1:8000`
- Default ingest target:
  - `http://127.0.0.1:8000/ingest/torq/dashboard-event`
- Override target:
  - Set `SOC_MONITOR_INGEST_URL` explicitly.

## Authentication Options

Set these in `.env`:

- `SOC_MONITOR_TOKEN`: access token or API key.
- `SOC_MONITOR_AUTH_TYPE`: `bearer` or `apikey`.
- `SOC_MONITOR_API_KEY_HEADER`: header name used when auth type is `apikey`.
- `SOC_MONITOR_INGEST_MODE`: `dashboard-event` (default) or `raw`.
- `SOC_MONITOR_CUSTOMER_ID`: used in DashboardEvent payload mapping.

Examples:

- Bearer:
  - `SOC_MONITOR_AUTH_TYPE=bearer`
  - Header: `Authorization: Bearer <SOC_MONITOR_TOKEN>`

- API key:
  - `SOC_MONITOR_AUTH_TYPE=apikey`
  - `SOC_MONITOR_API_KEY_HEADER=x-api-key`
  - Header: `x-api-key: <SOC_MONITOR_TOKEN>`

## Payload Mapping

By default (`SOC_MONITOR_INGEST_MODE=dashboard-event`), sandbox cases are transformed into the SOC Monitor `DashboardEvent` schema expected by `/ingest/torq/dashboard-event`.

Mapped fields include:

- `event_id` from sandbox case id
- `timestamp` from publish time
- `customer_id` from `SOC_MONITOR_CUSTOMER_ID`
- `category` set to `Threat Intel`
- `title`, `severity`, `confidence`, `status`, `summary`
- `linked_records` with case/hash/source metadata

Set `SOC_MONITOR_INGEST_MODE=raw` if you want to send the original sandbox payload as-is.

## Sandbox Source Payload

```json
{
  "eventType": "sandbox.case.publish",
  "publishedAtUtc": "2026-06-10T00:00:00.000Z",
  "sourceSystem": "cyber-sandbox",
  "case": {
    "caseId": "abc123",
    "sampleName": "invoice-loader",
    "source": "cyble",
    "sha256": "...",
    "status": "enriched",
    "riskScore": 81,
    "iocs": [],
    "intelligence": {},
    "notes": "..."
  }
}
```

## Success Expectations

- Any `2xx` response is treated as success.
- UI marks case as published and stores target URL.
- If `SOC_MONITOR_PLATFORM_URL` is set, UI also builds a direct case link:
  - `{SOC_MONITOR_PLATFORM_URL}/cases/{caseId}`

## Validation Tip

Use Postman or curl first with your token, then set matching values in `.env`.
