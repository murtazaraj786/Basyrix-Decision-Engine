# Codex Prompt — Basyrix MVP 1

Act as the test-driven implementation verifier and hardening engineer for **Basyrix Decision Engine SecOps MVP 1**.

Read first:

- `memory.md`
- `docs/mvp1-go-to-market.md`
- `prompts/claude-code-mvp1.md`
- the current branch diff against `main`
- all files changed for the MVP 1 golden path

## Mission

Verify, complete, and harden the SecOps golden path without redesigning the product or expanding scope.

The go-to-market product is **Basyrix Decision Engine SecOps**. It reduces alert fatigue, repetitive triage, cognitive load, and burnout. It augments analysts rather than replacing them.

AI is mandatory in MVP 1 for correlation, summarisation, prioritisation, KQL generation, and next-action recommendations. AI must remain governed by deterministic policy gates, human approvals where required, provenance, and audit evidence.

## Golden path to prove

```text
Sentinel / Defender / Torq alert
  -> operational situation
  -> TI / identity / sandbox enrichment
  -> bounded AI summary, confidence, rationale, KQL, recommendation
  -> deterministic SecOps policy gate
  -> human approval or safe simulation
  -> Hyper Automation workflow
  -> linked audit, compliance, and AI-governance evidence
```

The first use case is compromised identity response. The second is phishing/malware triage.

## Tasks

1. Inspect the current diff and repository state.
2. Build a requirement-to-code traceability table against `docs/mvp1-go-to-market.md` P0 and launch acceptance criteria.
3. Identify false-complete items, placeholders, insecure defaults, cross-tenant risks, missing persistence, and untested error paths.
4. Fix defects directly where the intended behaviour is clear.
5. Add tests before or alongside every behavioural fix.
6. Preserve existing Decision Engine invariants:
   - every action has an upstream gate
   - every execution path terminates in audit evidence
   - policies fail closed
   - reason nodes retain rationale
   - high-impact actions remain approval-controlled or simulated
7. Ensure AI evidence records include:
   - tenant and investigation IDs
   - provider/model
   - reasoner and prompt versions
   - bounded context source IDs
   - output
   - confidence
   - rationale
   - policy result
   - approval result
   - action result
   - timestamps
8. Validate tenant scoping at API, storage, workflow, AI-context, sandbox, TI, and audit boundaries.
9. Validate that uploaded malicious artefacts never pass through unsafe storage or UI paths.
10. Validate failure behaviour for unavailable MISP, sandbox, AI provider, Decision Engine, and downstream action adapters.
11. Verify CI and deployment workflows cover SecOps API, SOC Monitor, Sandbox, and relevant frontend tests.
12. Update docs only to describe verified behaviour.

## Required tests

Add or confirm tests for:

- duplicate-alert grouping
- explainable grouping rationale
- operational-situation correlation IDs
- bounded AI context
- no cross-tenant AI context leakage
- AI provenance persistence
- low-confidence and missing-evidence paths
- deterministic gate allow and deny
- analyst approval and rejection
- simulation mode
- successful and failed containment adapters
- sandbox and TI correlation
- compliance-evidence linkage
- audit completeness
- authentication and RBAC
- tenant isolation
- webhook validation
- rate limiting
- external dependency timeouts

## Constraints

- Do not create a replacement SIEM, SOAR, EDR, ITSM, CMDB, or vulnerability platform.
- Do not broaden the MVP into FinOps, DataOps, general CloudOps, or a standalone AI Ops UI.
- Do not enable autonomous destructive actions.
- Do not rewrite the five-engine architecture.
- Do not merge unrelated cleanup into the MVP changes.
- Do not claim deployment success without executing and recording the relevant verification.

## Final output

Produce:

1. A concise review of the implementation.
2. The fixes you made.
3. Tests added and commands run.
4. Remaining launch blockers ranked by severity.
5. A pass/fail result for every launch acceptance criterion in `docs/mvp1-go-to-market.md`.
6. A final recommendation: `pilot-ready`, `demo-ready only`, or `not ready`, with evidence.

Start by inspecting the diff and creating the traceability table. Then implement clear fixes immediately. Do not wait for further confirmation.