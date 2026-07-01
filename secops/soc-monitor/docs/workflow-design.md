# Workflow Design

## Control Plane

Torq is the orchestration and decisioning layer for SOC Monitor.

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
