# Workflow Design

## Control Plane

**Updated 2026-07-23:** `services/secops-api` (the real Basyrix SecOps engine —
DSL compiler, policy gate, D1 audit trail) is now a control plane for SOC
Monitor too, not just Torq. After every `POST /runs` execution it pushes a
`WorkflowResult` to this backend's `POST /ingest/torq/workflow-result`
endpoint (best-effort — see `services/secops-api/src/soc-monitor-bridge.ts`),
so SecOps engine runs show up on `/dashboard/workflows` the same way a Torq
result would. Torq integration, where it exists, is unaffected; this is an
additional source, not a replacement.

## Workflow Inputs

- Curated intelligence and telemetry from source systems.
- Existing MISP context and historical matches.

## Workflow Outputs

- Dashboard events for SOC Monitor.
- Workflow result summaries.
- Action outcomes and escalation records.

## Failure Handling

- Retry with bounded attempts.
- Emit failure dashboard events.
- Record workflow errors for operational metrics.
