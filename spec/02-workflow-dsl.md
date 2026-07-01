# Basyrix Decision Engine — Workflow DSL (v0)

Fabric is the shared backbone **and** the cross-engine fabric — the one substrate all 5 engines (GovernanceOps, AI Ops, SecOps, DataOps, FinOps) compile decisions onto and dispatch through, including into each other. A DataOps workflow can trigger a SecOps action node without a bespoke integration, because both run the same DSL through the same gate. This is the schema every decision compiles into and runs through. One grammar, one gate, one audit trail, regardless of which engine initiated the workflow or which engine's connectors it ultimately calls.

## Node types

| Node | Purpose |
|---|---|
| `trigger` | Entry point — event that starts a run |
| `reason` | LLM node — triage, classify, or decide; must emit `rationale` |
| `gate` | GovernanceOps policy check — hard stop, non-bypassable |
| `action` | Executes via native connector or external adapter |
| `audit` | Terminal node — writes the full run to the lineage log |

Every run is: `trigger → [reason]* → gate → action → audit`. `gate` is mandatory before any `action` node — this is enforced at the schema level, not left to workflow authors to remember.

## Schema

```yaml
workflow:
  id: string                    # unique workflow id
  name: string
  engine_origin: enum            # governance | ai_ops | secops | dataops | finops
  version: string

  trigger:
    type: enum                   # webhook | schedule | log_event | ticket | manual
    source: string                # e.g. "sentinel.alert", "webhook.inbound"
    filter: object                # optional match conditions

  nodes:
    - id: string
      type: enum                 # reason | gate | action | audit
      depends_on: [string]        # upstream node ids

      # type: reason
      prompt: string              # NL description of the decision to make
      inputs: [string]            # node ids or trigger fields feeding context
      output_schema: object       # expected structured output (e.g. {decision, confidence})
      rationale_required: true    # always true, not configurable

      # type: gate
      policy_ref: string          # policy-as-code reference (GovernanceOps)
      on_deny: enum               # halt | escalate | log_only
      on_allow: string            # next node id

      # type: action
      connector:
        mode: enum                # native | adapter
        target: string             # e.g. "sentinel", "power_automate.flow_id", "n8n.workflow_id"
        operation: string
        params: object
      requires_gate: string        # id of the gate node that authorized this action

      # type: audit
      log_fields: [string]         # which upstream outputs to persist
```

## Example — SecOps run, adapter connector

```yaml
workflow:
  id: wf-001
  name: "Suspicious OIDC token reuse → isolate + notify"
  engine_origin: secops
  version: "0.1"

  trigger:
    type: log_event
    source: "sentinel.alert"
    filter:
      alert_type: "oidc_token_anomaly"

  nodes:
    - id: triage
      type: reason
      prompt: "Assess whether this OIDC token reuse indicates credential compromise vs benign multi-device login. Consider geo velocity and device fingerprint."
      inputs: ["trigger"]
      output_schema: { decision: "compromise|benign", confidence: "float" }
      rationale_required: true

    - id: policy_check
      type: gate
      depends_on: ["triage"]
      policy_ref: "governance.identity.auto_isolate_v2"
      on_deny: escalate
      on_allow: isolate_action

    - id: isolate_action
      type: action
      depends_on: ["policy_check"]
      connector:
        mode: native
        target: "sentinel"
        operation: "revoke_token"
        params: { token_id: "{{trigger.token_id}}" }
      requires_gate: "policy_check"

    - id: notify_action
      type: action
      depends_on: ["policy_check"]
      connector:
        mode: adapter
        target: "power_automate.security_notify_flow"
        operation: "trigger"
        params: { channel: "soc-oncall", severity: "high" }
      requires_gate: "policy_check"

    - id: log
      type: audit
      depends_on: ["isolate_action", "notify_action"]
      log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status", "notify_action.status"]
```

## Enforcement rules (non-negotiable at parse time)

1. Any `action` node must declare `requires_gate` pointing to a `gate` node in its dependency chain — a workflow that skips the gate fails to compile.
2. Every `reason` node must emit `rationale` — no silent LLM decisions.
3. `audit` is required as a terminal node on every path — no workflow can complete without writing to lineage.

## Credential model — settled

**Thin proxy.** Fabric forwards to adapter targets (Power Automate, n8n, Tines) using credentials the customer's own tenant holds — Fabric never stores or rotates third-party secrets.

Rationale: Basyrix is a software platform, not a managed service — that positioning only holds if Fabric doesn't become a credential vault. Managed connections would expand blast radius the moment Fabric itself is a target, and would quietly turn "control plane" into "thing that holds your keys." Thin proxy keeps the security model consistent with everything else in the platform: Basyrix authorizes, it doesn't custody.

Every `action` node with `connector.mode: adapter` now carries a `credential_mode: thin_proxy` field, fixed, not configurable per-workflow.

## Example — cross-engine dispatch (DataOps → SecOps)

Proves the fabric claim: a DataOps trigger, gated once, executing through a SecOps connector — no bespoke integration between the two engines.

```yaml
workflow:
  id: wf-002
  name: "Data residency violation → quarantine workload"
  engine_origin: dataops
  version: "0.1"

  trigger:
    type: log_event
    source: "dataops.residency_scan"
    filter:
      finding: "workload_region_mismatch"

  nodes:
    - id: assess_severity
      type: reason
      prompt: "Determine whether this region mismatch is a residency policy violation or a benign latency-based replica sync."
      inputs: ["trigger"]
      output_schema: { decision: "violation|benign", confidence: "float" }
      rationale_required: true

    - id: policy_check
      type: gate
      depends_on: ["assess_severity"]
      policy_ref: "governance.data.residency_enforce_v1"
      on_deny: escalate
      on_allow: quarantine_action

    - id: quarantine_action
      type: action
      depends_on: ["policy_check"]
      connector:
        mode: native
        target: "secops"              # dispatch crosses into SecOps' territory
        operation: "quarantine_workload"
        credential_mode: thin_proxy
      requires_gate: "policy_check"

    - id: notify_action
      type: action
      depends_on: ["policy_check"]
      connector:
        mode: adapter
        target: "n8n.dataops_notify_workflow"
        operation: "trigger"
        credential_mode: thin_proxy
      requires_gate: "policy_check"

    - id: log
      type: audit
      depends_on: ["quarantine_action", "notify_action"]
      log_fields: ["assess_severity.rationale", "policy_check.result", "quarantine_action.status"]
```

`engine_origin: dataops` with a `target: secops` action node is the whole point — one gate, one DSL, no custom DataOps↔SecOps integration required.
