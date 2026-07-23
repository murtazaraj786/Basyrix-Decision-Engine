# Basyrix Fabric — Universal Orchestration Engine (v0)

> **Parked 2026-07-23.** Disconnected from the active build for now — see the
> note at the top of `00-master-architecture.md`. Kept in git, not deleted.

**Positioning:** Torq's execution model + Power Automate's breadth, minus the walled garden — with an LLM reasoning layer at every node, and every action gated by GovernanceOps before it fires.

## Where this sits

Fabric is both things at once, not one or the other:

1. **The backbone** — every one of the 5 engines expresses its decisions in the same DSL and runs them through the same gate mechanism. No engine has its own bespoke execution path.
2. **The fabric across the 5 gates** — it's the connective tissue that lets a decision originating in one engine (say, DataOps flags a residency violation) trigger action through another (SecOps isolates the workload) without a custom integration between them. One substrate, five engines dispatching onto it.

```
   [GovernanceOps] [AI Ops] [SecOps] [DataOps] [FinOps]
          │            │        │        │         │
          └────────────┴────────┴────────┴─────────┘
                            │
                 ┌───────────────────────┐
                 │     BASYRIX FABRIC      │
                 │  DSL + gate + connectors │
                 │  + audit — shared by all │
                 └───────────────────────┘
```

GovernanceOps' hard-stop priority isn't just "first in sequence" — it's structurally enforced *inside* Fabric: the DSL's `gate` node is mandatory before any `action` node compiles, for every engine's workflows, not just security ones. That's what makes "AI can execute. Basyrix authorizes." true platform-wide rather than a slogan that only holds for SecOps.

## Architecture — 5 layers

**1. Trigger Layer**
Event-agnostic ingestion — cloud logs, Sentinel alerts, ITSM tickets, webhooks, schedules, business events (not just security). Anything that emits a signal can start a workflow.

**2. Reasoning Layer (LLM at every node)**
- Natural language → workflow DSL compilation (author playbooks by describing intent, same pattern as NL→KQL)
- LLM triage/decision nodes mid-workflow (branch logic based on judgment, not just rules)
- Every LLM decision emits a rationale string — mandatory, not optional, for audit

**3. Governance Gate**
Every action request — regardless of trigger source or which engine initiated it — passes through GovernanceOps policy check before execution. This is the hard stop. No bypass path, including for LLM-initiated actions.

**4. Action / Connector Layer**
Dual-mode, not either/or:
- **Native connectors** for core targets (Sentinel, Azure/AWS/GCP APIs, Terraform, Ansible)
- **Adapter framework** to call *into* existing tools customers already run: Power Automate flows, Zapier zaps, n8n workflows, Tines stories, Torq workflows

Rationale: enterprises won't rip out existing automation investment. Fabric orchestrates *across* tools rather than demanding replacement — this is the "cross-compatibility" requirement and it's also a faster enterprise sales motion (integrate, don't migrate).

**5. Audit / Lineage Layer**
Every run logged with full reasoning chain (LLM rationale + policy check result + action outcome), tied into the cross-cloud lineage tracking already scoped for Data Classification. One audit trail across security, data, and business workflows — not three siloed logs.

## v0 scope (minimum demoable slice)

To keep this buildable, not a research project:
- 1 trigger type (webhook)
- 1 LLM reasoning node (NL intent → DSL + a triage decision)
- 1 governance gate check (allow/deny against a mock policy)
- 2 connector targets: 1 native (mock Sentinel action) + 1 external adapter (Power Automate or n8n)
- Full audit trail rendered as a timeline

## Open decisions

1. **Name** — "Basyrix Fabric" is my working default. Alternatives: Basyrix Flow (collides with Power Automate's old name — avoid), Basyrix Wire, ExecOps.
2. **v0 form factor** — spec is done here. Next artifact is either (a) the workflow DSL/schema itself, or (b) an interactive prototype (visual builder + live run showing gate → LLM node → connector → audit trail).

Which do you want next — DSL first or the interactive prototype?
