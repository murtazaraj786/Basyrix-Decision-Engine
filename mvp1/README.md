# Basyrix MVP 1

## Primary go-to-market product

**Basyrix Decision Engine SecOps**

MVP 1 reduces alert fatigue, repetitive triage, cognitive load, and operational burnout. It augments SOC analysts and operations teams rather than replacing them.

> Reduce the noise. Add the context. Automate the toil. Keep people in control.

## Operating model

```text
alert / event / suspicious artefact
  -> deduplicate and correlate
  -> enrich with identity, asset, threat-intelligence, and sandbox context
  -> AI summary, prioritisation, KQL, and recommended next action
  -> deterministic fail-closed policy gate
  -> human approval where required
  -> Hyper Automation workflow
  -> audit, compliance, and AI-governance evidence
```

## MVP 1 source documents

- [Scope, launch gates, and implementation TODO](../docs/mvp1-go-to-market.md)
- [Claude Code implementation prompt](../prompts/claude-code-mvp1.md)
- [Codex verification and hardening prompt](../prompts/codex-mvp1.md)
- [Repository source of truth](../memory.md)

## Golden paths

1. Alert-fatigue reduction and operational-situation correlation
2. Compromised-identity investigation and governed response
3. Phishing and malware triage using threat intelligence and sandbox evidence

## Product principles

- AI is mandatory for correlation, summarisation, prioritisation, KQL generation, and next-action recommendations.
- AI does not independently authorise consequential actions.
- Deterministic policy gates remain fail-closed.
- Human approval is required where impact or risk demands it.
- Every workflow must produce linked audit, compliance, and AI-governance evidence.
- Basyrix complements existing SIEM, EDR, SOAR, ITSM, threat-intelligence, and sandbox tooling.

## Work boundary

MVP 1 must not be delayed for replacement-platform functionality, a universal connector marketplace, a full CMDB, broad multicloud optimisation, or a standalone AI Ops product. AI-governance evidence is included inside MVP 1 as the foundation for increasingly autonomous AI systems.
