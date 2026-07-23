# Basyrix Decision Engine — Master Architecture (v0)

> **Parked 2026-07-23.** The cross-engine "Fabric" backbone described below is
> not the current build focus — it read as gimmicky ahead of having a real
> engine + app + APIs behind it. Priority right now is Hyper-Automation
> (`app/automation.html`) and the SecOps engine (`services/secops-api/`),
> which already run for real. This doc, and `01-fabric-backbone.md`, stay in
> git for when the cross-engine story is worth revisiting, not deleted.

**"AI can execute. Basyrix authorizes."** This is the full stack that makes that literally true, not a slogan — one trace through it, top to bottom.

## The stack, in one picture

```
   [GovernanceOps] [AI Ops] [SecOps] [DataOps] [FinOps]
          │            │        │        │         │
          └────────────┴────────┴────────┴─────────┘
                            │
                 ┌───────────────────────┐
                 │     BASYRIX FABRIC      │   ← backbone + cross-engine fabric
                 │  (backbone-v0-spec.md)   │      one substrate, five engines
                 └───────────────────────┘
                            │
          trigger → reason → GATE → action → audit
                              │        │        │
                    ┌─────────┘        │        └─────────┐
              POLICY-AS-CODE     (executes via      COMPLIANCE-AS-CODE
              resolves policy_ref  native/adapter    reads audit log_fields,
              fail-closed          connector,         maps to DORA/FCA/GDPR/PRA,
              (policy-as-code.md)  thin_proxy creds    status computed not authored
                                                        (compliance-as-code.md)
```

Every workflow, from any engine, is one pass through this. Nothing skips a step — the DSL schema won't compile an `action` node without a `gate`, and a `gate` without a resolvable `policy` fails closed rather than defaulting open.

## One trace, every layer firing

Using wf-001 (Sentinel flags OIDC token reuse) as the through-line:

| Step | Layer | What happens | Where it's defined |
|---|---|---|---|
| 1 | **Trigger** | `sentinel.alert` fires on `oidc_token_anomaly` | `decision-engine-dsl-v0.md` |
| 2 | **Reason** | LLM node assesses compromise vs benign multi-device login, must emit rationale | `decision-engine-dsl-v0.md` |
| 3 | **Gate** | `policy_check` resolves `governance.identity.auto_isolate_v2` | `policy-as-code-v0.md` |
| 3a | **Policy evaluation** | conditions checked (`decision=compromise`, `confidence≥0.75`); fail-closed if unresolvable | `policy-as-code-v0.md` |
| 4 | **Action** | native connector revokes token; adapter connector notifies via Power Automate, `thin_proxy` credentials | `decision-engine-dsl-v0.md` |
| 5 | **Audit** | run written to lineage log with rationale + policy result + action status | `decision-engine-dsl-v0.md` |
| 6 | **Compliance read** | that same audit record satisfies both `dora.ict.art9` and `fca.sysc.13.7` — one gate check, two regulatory proof points | `compliance-as-code-v0.md` |

wf-002 (DataOps residency violation → SecOps quarantine) proves the same trace works when trigger and action land in *different* engines — no bespoke DataOps↔SecOps integration, same gate, same policy fail-closed default, same audit-to-compliance fan-out into `gdpr.art44` and `pra.outsourcing.3.4`.

## What's built

| Piece | Status | File |
|---|---|---|
| Positioning + backbone/fabric framing | Done | `basyrix-fabric-v0-spec.md` |
| Workflow DSL schema + enforcement rules | Done | `basyrix-decision-engine-dsl-v0.md` |
| Cross-engine example (wf-002) | Done | `basyrix-decision-engine-dsl-v0.md` |
| Credential model (thin proxy, settled) | Done | `basyrix-decision-engine-dsl-v0.md` |
| Policy-as-Code schema + 2 live policies | Done | `basyrix-policy-as-code-v0.md` |
| Compliance-as-Code schema + 4 mapped controls | Done | `basyrix-compliance-as-code-v0.md` |
| Interactive reference implementation | Done | `decision-engine-builder.jsx` — Canvas / DSL / Policy / Compliance tabs, both workflows, live policy resolution from gate nodes |

The `.jsx` is the single artifact that actually *demonstrates* every row above in one interface — it's the reference implementation of this document, not a separate thing.

## Open decisions (consolidated, nothing new)

1. **Policy authoring surface** — this YAML schema now, Rego as an optional runtime evaluator later. Default: keep YAML as the surface compliance owners actually read.
2. **Framework coverage** — DORA / FCA SYSC / GDPR / PRA now, matching the UK/EU financial services beachhead. ISO 27001 / SOC 2 held until a design partner asks, unless you want them pre-built for broader pre-sales collateral.

## What v0 does not yet cover

Named explicitly so it isn't mistaken for done: multi-tenant policy inheritance, policy versioning/rollback workflow, drift alerting when a control moves from `compliant` to `gap`, and the actual adapter auth handshake for Power Automate/n8n/Tines (thin-proxy model is decided, the implementation isn't built).
