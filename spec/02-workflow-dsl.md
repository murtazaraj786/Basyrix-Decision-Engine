# Basyrix Decision Engine — Workflow DSL (v0)

Fabric is the shared backbone **and** the cross-engine fabric — the one substrate all 5 engines (GovernanceOps, AI Ops, SecOps, DataOps, FinOps) compile decisions onto and dispatch through, including into each other. A DataOps workflow can trigger a SecOps action node without a bespoke integration, because both run the same DSL through the same gate. This is the schema every decision compiles into and runs through. One grammar, one gate, one audit trail, regardless of which engine initiated the workflow or which engine's connectors it ultimately calls.

## Node types

| Node | Purpose |
|---|---|
| `trigger` | Entry point — event that starts a run |
| `reason` | LLM node — triage, classify, or decide; must emit `rationale` |
| `gate` | GovernanceOps policy check — hard stop, non-bypassable |
| `action` | Executes via native connector or external adapter |
| `loop` | Iterates a `reason`/`action` body once per item in a resolved array |
| `condition` | Branches to a `true` or `false` body based on a context field comparison; branches may nest |
| `audit` | Terminal node — writes the full run to the lineage log |

Every run is: `trigger → [reason]* → gate → [loop|condition]* → action → audit`. `gate` is mandatory before any `action` node — this is enforced at the schema level, not left to workflow authors to remember. `loop` bodies are gated once, upstream, not per iteration — see "Loops" below for why. `condition` branches inherit the same gate authorization rather than re-requesting it per branch, for the same reason.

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

      # type: loop
      over: string                 # context field path resolving to an array (e.g. "trigger.targets")
      body: [string]                # node ids to execute once per item -- must be type reason or action
      max_iterations: int           # default 100 -- resolved array longer than this fails closed

      # type: condition
      field: string                 # context field path to evaluate (e.g. "triage.decision")
      operator: enum                 # equals | in | gte | lte | contains
      value: any                    # value to compare 'field' against
      branches:
        true: [string]               # node ids to execute if the comparison is met -- reason, action, or condition
        false: [string]              # node ids to execute otherwise -- at least one of true/false must be non-empty

      # type: audit
      log_fields: [string]         # which upstream outputs to persist

      # any node type
      stage: string                 # optional -- id of an entry in workflow.stages

  stages:                          # optional -- declares multi-stage sequencing
    - id: string
      name: string
```

## Loops

`loop` iterates a `reason`/`action` body once per item in an array resolved from run context (a prior `reason` node's structured output, or a trigger field — e.g. a triage node that returns a list of affected hosts). Design choices, deliberate:

- **Gated once, not per iteration.** The `gate` node authorizing a loop's actions sits *upstream* of the loop, not inside it — one policy decision covers the whole batch. Re-evaluating the gate per item would let a single borderline case silently produce a mix of allowed/denied actions in one run with no single audit-able decision; gating upstream keeps "one policy check, one authorization" intact, matching the rest of the DSL's gate semantics.
- **Body nodes are restricted to `reason` and `action`.** No nested `loop`, no `gate`, no `audit` inside a body — keeps iteration semantics simple and avoids re-litigating the gate-before-action and audit-terminal invariants per iteration. A loop's body nodes are *not* independent path terminals themselves — the loop node they belong to is what the rest of the graph depends on downstream.
- **`over` must resolve to an actual array at run time — fail-closed, not silently skipped.** An unresolvable field or a non-array value halts the run with an error, the same posture as an unresolvable policy condition denying rather than passing.
- **`max_iterations` is a hard cap, not a soft warning.** A resolved array longer than the cap fails the run closed rather than running an unbounded/unexpectedly large batch of actions.

Each iteration gets `item` (the current array element) and `index` in its context, in addition to everything the outer run already resolved (trigger, upstream reason/gate outputs) — so loop-body `reason` prompts and `action` params can reference the current item.

## Conditions

`condition` evaluates `field`/`operator`/`value` against run context and executes only the matched branch's body — the visual-designer equivalent of the branching diamond in a Torq/Logic Apps canvas, but compiled into the same DSL every engine already runs. Design choices, deliberate:

- **Fails closed to the `false` branch, not the whole run.** An unresolved `field` or a type-incompatible comparison (e.g. `gte` against a string) does not halt the workflow the way an unresolvable `loop.over` does — it takes the `false` branch and marks the result `fail_closed: true`. A condition is control flow, not an authorization decision; the safe default is "don't take the branch you can't prove," not "kill the run," which is why this posture differs from `loop`'s hard fail-closed halt.
- **Branches inherit the gate active before the condition — not a fresh one per branch.** Same rationale as loop bodies: one policy decision authorizes everything the condition fans out to, on either branch.
- **Branch nodes may be `reason`, `action`, or another `condition` — nesting is native, not a workaround.** A branch containing a nested `condition` (e.g. "if IPv4 → is it in the block list? if yes → …") compiles and runs directly; the parent branch's node list is just the nested condition's id, and the nested condition owns its own `branches`.
- **The branch not taken is not executed — its nodes are recorded as `skipped_branch` in the run trace,** including, recursively, every node inside a nested condition that itself sits inside the skipped branch. Nothing in a skipped branch touches context, dispatches a connector, or is billed/audited as having run.
- **Branch body nodes are not independent path terminals**, exactly like loop body nodes — the `condition` node itself is what the rest of the graph (typically `audit`) depends on downstream, not its branch children.

## Multi-stage workflows

`stages` is optional, declared once at the top level as an ordered list; nodes opt in via a `stage: <id>` field. When `stages` is present, it's enforced, not cosmetic: **a node cannot depend on a node in a later-declared stage** — dependency edges may only point at the same stage or an earlier one. This is what makes "Stage 1: Triage, Stage 2: Response" a real sequencing guarantee rather than a label a workflow author could silently violate by wiring a Stage 1 node to consume a Stage 2 output.

Workflows that don't declare `stages` are unaffected — `stage` fields are ignored when no `workflow.stages` list exists, so existing workflows (wf-001, wf-002 below) compile unchanged.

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

## Example — multi-stage loop, n8n + Power Automate adapters

Proves the other two claims: a gate authorizing a batch once, a `loop` fanning that authorization out over N items instead of the workflow author hand-rolling N action nodes, and multi-stage sequencing enforced at compile time rather than left as a convention.

```yaml
workflow:
  id: wf-003
  name: "Mass credential exposure → revoke each affected token, notify via n8n and Power Automate"
  engine_origin: secops
  version: "0.1"

  stages:
    - id: triage
      name: "Triage"
    - id: response
      name: "Response"

  trigger:
    type: log_event
    source: "sentinel.alert"
    filter:
      alert_type: "bulk_credential_exposure"

  nodes:
    - id: assess
      type: reason
      stage: triage
      prompt: "Determine whether the exposed token list represents active compromise vs a benign key-rotation event, and confirm the affected host list."
      inputs: ["trigger"]
      output_schema: { decision: "compromise|benign", confidence: "float", affected_hosts: "array" }
      rationale_required: true

    - id: policy_check
      type: gate
      stage: triage
      depends_on: ["assess"]
      policy_ref: "governance.identity.bulk_revoke_v1"
      on_deny: escalate
      on_allow: revoke_each

    # One gate decision authorizes the whole batch -- see "Loops" above for why
    # loops aren't gated per iteration.
    - id: revoke_each
      type: loop
      stage: response
      depends_on: ["policy_check"]
      over: "assess.affected_hosts"
      body: ["revoke_action"]
      max_iterations: 250

    - id: revoke_action
      type: action
      depends_on: ["revoke_each"]
      requires_gate: "policy_check"
      connector:
        mode: native
        target: "sentinel"
        operation: "revoke_token"
        params: { host: "{{item}}" }        # {{item}} = current loop iteration value

    - id: notify_n8n
      type: action
      stage: response
      depends_on: ["revoke_each"]
      requires_gate: "policy_check"
      connector:
        mode: adapter
        target: "n8n.security_revoke_batch_workflow"
        operation: "trigger"
        params: { channel: "soc-oncall", host_count: "{{revoke_each.count}}" }
        credential_mode: thin_proxy

    - id: notify_power_automate
      type: action
      stage: response
      depends_on: ["revoke_each"]
      requires_gate: "policy_check"
      connector:
        mode: adapter
        target: "power_automate.security_incident_flow"
        operation: "trigger"
        params: { severity: "high" }
        credential_mode: thin_proxy

    - id: log
      type: audit
      stage: response
      depends_on: ["revoke_each", "notify_n8n", "notify_power_automate"]
      log_fields: ["assess.rationale", "policy_check.result", "revoke_each.count"]
```

Notes:
- `revoke_action` is `revoke_each`'s loop body — it doesn't appear as its own top-level path; it runs once per item in `assess.affected_hosts`, each run getting `{{item}}` bound to the current host.
- `notify_n8n` and `notify_power_automate` are two independent adapter connectors dispatched off the same gate decision — Fabric's connector layer is dual-mode (native + adapter) and multi-target, not locked to one external tool.
- Every `response`-stage node depends only on `triage`-stage or `response`-stage nodes — a `response`-stage node depending on something not yet decided in `triage` would fail to compile.

## Example — branching condition, compiled from the Hyper-Automation designer

This is what `app/automation.html`'s canvas actually compiles to and runs when its Condition step branches — the true/false diamond a Torq or Logic Apps user would recognize, expressed as this DSL's native `condition` node rather than a separate visual-only construct:

```yaml
workflow:
  id: wf-004
  name: "Severity check → isolate + page, or notify only"
  engine_origin: secops
  version: "0.1"

  trigger:
    type: log_event
    source: "basyrix.secops.alert.created"
    filter: { event_type: "alert.created" }

  nodes:
    - id: triage
      type: reason
      prompt: "Classify the alert, assess severity, and recommend an action."
      inputs: ["trigger"]
      output_schema: { decision: "critical|high|medium|low", confidence: "float" }
      rationale_required: true

    - id: policy_check
      type: gate
      depends_on: ["triage"]
      policy_ref: "governance.security.auto_remediate"
      on_deny: escalate

    - id: severity_check
      type: condition
      depends_on: ["policy_check"]
      field: "triage.decision"
      operator: equals
      value: "critical"
      branches:
        true: ["isolate_action", "page_soc"]
        false: ["notify_slack"]

    - id: isolate_action
      type: action
      depends_on: ["severity_check"]
      requires_gate: "policy_check"
      connector: { mode: adapter, target: "torq.isolate-endpoint-v2", operation: "trigger", credential_mode: thin_proxy }

    - id: page_soc
      type: action
      depends_on: ["severity_check"]
      requires_gate: "policy_check"
      connector: { mode: adapter, target: "notify.pagerduty", operation: "send", credential_mode: thin_proxy }

    - id: notify_slack
      type: action
      depends_on: ["severity_check"]
      requires_gate: "policy_check"
      connector: { mode: adapter, target: "notify.slack", operation: "send", credential_mode: thin_proxy }

    - id: audit_log
      type: audit
      depends_on: ["triage", "policy_check", "severity_check"]
      log_fields: ["triage.rationale", "policy_check.result", "severity_check.branch"]
```

Only one of `{isolate_action, page_soc}` or `{notify_slack}` executes per run — the other side is recorded in the run trace as `skipped_branch`, never dispatched, never billed against a connector.
