# Basyrix Policy-as-Code (v0)

Every `gate` node in the Fabric DSL resolves a `policy_ref` string to a real, versioned, testable policy object. This is that object's schema — the thing GovernanceOps actually evaluates, not just a label in a YAML file.

## Versioning & rollback

Policy changes are not exempt from the fabric they govern — a version change to a policy is itself an action that requires a gate. This is deliberate: if policy edits could bypass Fabric, GovernanceOps would have a hole in it by construction.

```yaml
policy:
  id: string
  version: string
  version_history:
    - version: string
      change: string             # human-readable diff summary
      changed_by: string
      timestamp: string
  rollback:
    allowed: bool
    requires_gate: "governance.policy_change_approval"   # meta-policy: gates changes to policies
```

`governance.policy_change_approval` is itself a policy, evaluated the same way as any other — a version bump or rollback compiles to an `action` node like everything else, and won't execute without passing its own gate.

## Live example — version history for the identity policy

```yaml
policy:
  id: governance.identity.auto_isolate_v2
  version: "2.1"
  version_history:
    - version: "2.0"
      change: "Initial auto-isolate authorization, confidence threshold 0.60"
      changed_by: "Head of SecOps"
      timestamp: "2026-03-14T09:00:00Z"
    - version: "2.1"
      change: "Raised confidence threshold to 0.75 after a false-positive review found benign multi-device logins triggering isolation."
      changed_by: "Head of SecOps"
      timestamp: "2026-06-02T11:20:00Z"
  rollback:
    allowed: true
    requires_gate: "governance.policy_change_approval"
```

## Schema

```yaml
policy:
  id: string                    # dotted namespace, matches policy_ref in gate nodes
  version: string
  description: string
  applies_to: [enum]             # which engines' gates may reference this policy
  severity: enum                 # low | medium | high | critical

  conditions:                    # evaluated against upstream reason-node output + trigger context
    - field: string               # e.g. "triage.decision", "trigger.region"
      operator: enum              # equals | in | gte | lte | contains
      value: any

  effect: enum                   # allow | deny | escalate
  escalation:
    channel: string
    sla_minutes: int

  owner: string                  # accountable role — a person or team, not a system
  review_cycle: enum             # monthly | quarterly | annual
```

A policy that fails to evaluate — missing field, unresolvable condition — defaults to `deny`. Fail-closed, not fail-open. This is non-negotiable at the engine level, same as the gate-before-action rule in Fabric.

## Live examples — the two policies already in use

```yaml
policy:
  id: governance.identity.auto_isolate_v2
  version: "2.1"
  description: "Authorizes automatic token revocation when OIDC reuse is assessed as likely credential compromise."
  applies_to: [secops]
  severity: critical

  conditions:
    - field: triage.decision
      operator: equals
      value: compromise
    - field: triage.confidence
      operator: gte
      value: 0.75

  effect: allow
  escalation:
    channel: soc-oncall
    sla_minutes: 15

  owner: "Head of SecOps"
  review_cycle: quarterly
```

```yaml
policy:
  id: governance.data.residency_enforce_v1
  version: "1.0"
  description: "Authorizes workload quarantine when a residency scan finds a genuine region mismatch, not a benign replica sync."
  applies_to: [dataops]
  severity: high

  conditions:
    - field: assess_severity.decision
      operator: equals
      value: violation
    - field: assess_severity.confidence
      operator: gte
      value: 0.7

  effect: allow
  escalation:
    channel: data-governance-oncall
    sla_minutes: 30

  owner: "Head of Data Governance"
  review_cycle: quarterly
```

## Why this and not raw Rego / OPA

Rego is the honest alternative and worth naming: it's the industry-standard policy language and reusing it would save building an evaluator from scratch. The tradeoff is audience — Basyrix's policy authors are compliance and governance owners, not engineers, and the schema above needs to read like a control document because it doubles as one (see Compliance-as-Code). v0 default: this YAML schema, compiled internally to whatever evaluation engine is fastest to build — Rego stays an option for the runtime, not the authoring surface.
