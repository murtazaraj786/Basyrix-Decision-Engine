# Data Model Overview

SOC Monitor uses a common model for findings, indicators, assets, workflow runs, and dashboard events.

## Design Rules

- Stable IDs for deduplication and traceability.
- Customer scoping on tenant-relevant entities.
- Source references preserved for auditability.
- Time fields represented in ISO 8601 UTC.

## Initial Schemas

- dashboard-event.schema.json
- workflow-result.schema.json
