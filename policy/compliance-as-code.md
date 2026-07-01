# Basyrix Compliance-as-Code (v0)

Policy-as-Code answers "what is authorized." Compliance-as-Code answers "which regulatory obligation does that authorization satisfy, and can we prove it." It's a layer on top, not a parallel system — every control here maps to one or more Policy-as-Code policies, and every proof point comes from Fabric's existing audit/lineage log. No separate evidence pipeline to build and drift out of sync.

## Drift detection

`status` is computed against an evaluation window, not just "does any evidence exist." A control that had evidence last quarter but nothing in the current window is stale — that's `drift`, distinct from `gap` (never had a mapped policy execute at all).

```yaml
control:
  ...
  drift_detection:
    evaluation_window_minutes: int
    on_drift:
      channel: string
      severity: enum              # low | medium | high | critical
    last_evidence_at: timestamp    # computed from Fabric audit log, not authored
```

## Worked example — a control drifting

```yaml
control:
  id: gdpr.art44
  framework: GDPR
  drift_detection:
    evaluation_window_minutes: 1440   # 24h
    on_drift:
      channel: data-governance-oncall
      severity: high
    last_evidence_at: "2026-06-28T14:02:00Z"   # 3 days ago, window is 24h → DRIFT
```

If `governance.data.residency_enforce_v1` hasn't fired in 24 hours — no residency scans running, not necessarily any actual violation — the control flips from `compliant` to `drift` and pages `data-governance-oncall`. This catches the case an auditor actually cares about: not "did a violation happen" but "is the control still alive and evaluating." A control that silently stopped running is worse than one that ran and found nothing, and this is the layer that tells the difference.

## Schema

```yaml
control:
  id: string                     # e.g. dora.ict.art9, gdpr.art32
  framework: enum                 # DORA | FCA_SYSC | GDPR | PRA_OUTSOURCING | ISO27001
  title: string
  description: string

  mapped_policies: [string]       # Policy-as-Code policy ids that satisfy this control

  evidence_source:
    node_type: enum                # audit
    log_fields: [string]           # which Fabric audit fields serve as proof

  evaluation: enum                # continuous | periodic
  status: enum                     # compliant | drift | gap   ← computed, never hand-set
```

`status` is never authored — it's derived at query time by checking whether every `mapped_policies` entry has a corresponding non-empty `evidence_source` in the last evaluation window. A control with a mapped policy but no matching audit records in-window shows `gap`, not `compliant` — silence is treated as unproven, not as passing.

## Live examples — mapped to the two policies already in production

```yaml
control:
  id: dora.ict.art9
  framework: DORA
  title: "ICT-related incident detection and response"
  description: "Financial entities must detect anomalous activities and respond promptly, including automated response mechanisms for identified threats."
  mapped_policies: ["governance.identity.auto_isolate_v2"]
  evidence_source:
    node_type: audit
    log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status"]
  evaluation: continuous
```

```yaml
control:
  id: fca.sysc.13.7
  framework: FCA_SYSC
  title: "Operational risk — system security"
  description: "Firms must maintain effective controls over IT systems, including timely response to security incidents."
  mapped_policies: ["governance.identity.auto_isolate_v2"]
  evidence_source:
    node_type: audit
    log_fields: ["policy_check.result", "notify_action.status"]
  evaluation: continuous
```

```yaml
control:
  id: gdpr.art44
  framework: GDPR
  title: "General principle for data transfers"
  description: "Personal data must not be transferred outside approved jurisdictions without an adequate safeguard."
  mapped_policies: ["governance.data.residency_enforce_v1"]
  evidence_source:
    node_type: audit
    log_fields: ["assess_severity.rationale", "policy_check.result", "quarantine_action.status"]
  evaluation: continuous
```

```yaml
control:
  id: pra.outsourcing.3.4
  framework: PRA_OUTSOURCING
  title: "Data location and sub-outsourcing oversight"
  description: "Firms must know and control where regulated data physically resides, including within multi-cloud estates."
  mapped_policies: ["governance.data.residency_enforce_v1"]
  evidence_source:
    node_type: audit
    log_fields: ["assess_severity.rationale", "quarantine_action.status"]
  evaluation: continuous
```

## What this buys commercially

For the UK/EU financial services beachhead, this turns every Fabric run into standing audit evidence rather than something an auditor has to be walked through manually. A single OIDC isolate workflow already services both a DORA control and an FCA SYSC control from one execution — one gate check, two regulatory proof points, zero extra instrumentation. That mapped-policies fan-out (one policy servicing many controls) is the actual leverage point worth building first.

## Open question

Framework coverage is currently DORA / FCA SYSC / GDPR / PRA — matches the stated UK/EU financial services beachhead. Add ISO 27001 and SOC 2 now (broader enterprise credibility, useful pre-sales collateral even outside financial services) or hold until a design partner asks for them specifically?
