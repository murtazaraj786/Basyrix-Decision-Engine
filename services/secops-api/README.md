# secops-api

SecOps's independent slice of the Decision Engine: DSL compilation, four
fail-closed policy gates, and a D1-backed audit trail. No shared runtime with
the other four engines — `src/engine.ts` here is a deliberate duplicate of the
same file in `dataops-api/`, `govops-api/`, `aiops-api/`, and `finops-api/`.
This is the current build priority alongside `app/automation.html`
(Hyper-Automation) — see the root README's Status section.

## D1 database

Uses `basyrix-secops` (its own dedicated database, created 2026-07-22). Until
then this pointed at `basyrix-audit` — the same database
`services/legacy-monolith-api/` still uses — an accidental holdover from
before the per-engine naming convention existed, not an intentional shared
audit trail. Both were empty (0 tables) at the time of the split, so no data
was at risk in decoupling them.

## Recovery note

This service's logic did not exist in any of the four Basyrix repos before
this commit. It was reconstructed from the deployed bundle of the live,
unversioned `basyrix-decision-engine` Worker — see `services/README.md` for
the full recovery context. Every code path, string, and error message was
preserved from the original; only esbuild's scope-collision variable renames
were cleaned up and type annotations were added back (the compiled bundle
strips all of them).

Before the first deploy from this source, diff `wrangler.toml` against
whatever the live Worker's dashboard configuration actually is — the
`nodejs_compat` flag is inferred from the bundle's polyfills, not confirmed.

## Seeded content

11 policies, 11 workflows:

- `wf-001` suspicious OIDC token reuse → triage → gate
  (`governance.identity.auto_isolate_v2`) → revoke token + notify SOC → audit
- `wf-002` brute-force / credential-stuffing burst → triage → gate
  (`governance.identity.account_lockout_v1`) → lock account + notify → audit
- `wf-003` phishing email delivered → triage → gate
  (`governance.email.quarantine_v1`) → quarantine message + notify → audit
- `wf-004` ransomware behavior detected → triage → gate
  (`governance.endpoint.isolate_v1`) → isolate device + notify → audit
- `wf-005` DLP exfiltration attempt → triage → gate
  (`governance.data.block_egress_v1`) → block egress + notify SOC → audit
- `wf-006` lateral movement detected → triage → gate
  (`governance.network.lateral_movement_v1`) → isolate segment + notify SOC → audit
- `wf-007` privilege escalation attempt → triage → gate
  (`governance.identity.escalation_revoke_v1`) → revoke elevated access + notify → audit
- `wf-008` C2 beacon matched against the URLhaus/ThreatFox IOC feed → triage → gate
  (`governance.network.c2_block_v1`) → block indicator + notify SOC → audit
- `wf-009` MFA push-bombing / fatigue attack → triage → gate
  (`governance.identity.mfa_disable_v1`) → disable MFA push + notify → audit
- `wf-010` Intune baseline drift → triage → gate
  (`governance.identity.intune.compliance_enforce_v1`) → mark device
  non-compliant + notify endpoint engineering → audit
- `wf-011` MDE protection regressed → triage → gate
  (`governance.security.mde.baseline_enforce_v1`) → re-apply the baseline
  profile + notify SOC → audit

Controls: `dora.ict.art9`, `fca.sysc.13.7`, `nis2.art21` — all three mapped
across the nine policies. The five newer policies (`wf-005`–`wf-009`) also
each carry a dedicated MITRE ATT&CK technique control — `mitre.t1048` (data
exfiltration), `t1021` (lateral movement), `t1068` (privilege escalation),
`t1071` (C2), `t1621` (MFA fatigue) — tying the response back to the
technique it counters.

`test/data.test.ts` asserts every seeded workflow actually compiles, every
gate's `policy_ref` resolves, every policy has a reasoner config, and each
policy's allow conditions are satisfiable by its own workflow's triage output.

## Security baselines

The Microsoft security baselines from the
[SecurityBaselines](https://github.com/murtazaraj786/SecurityBaselines) repo,
served to the SecOps dashboard (`app/monitor.html`) and the Decision Engine
canvas (`app/fabric.html`). Two files, deliberately kept apart:

| File | Contents | Edited by |
|---|---|---|
| `src/baselines.generated.ts` | 183 baseline files as facts: name, product, platform, category, what it configures, source path + sha256 | `scripts/build-baselines.mjs` only |
| `src/baselines.ts` | 24 fail-closed posture policies, their compliance-control mappings, and the matchers that decide which catalog items back which policy | by hand, under review |

That split is the point. SecurityBaselines is a separate repo with no shared
runtime — a Worker has no filesystem, and the two deploy independently — so the
catalog is extracted ahead of time and committed. Regenerating it after an
upstream change can add, remove or re-describe catalog items, but it cannot
quietly downgrade a severity or drop a control mapping somebody signed off on.

```bash
npm run baselines:build -- --source ../../../SecurityBaselines   # regenerate
npm run baselines:check -- --source ../../../SecurityBaselines   # fail if stale
```

Posture policies are *not* the action-authorization policies in `data.ts`.
Those gate an action ("may the engine isolate this device?") and are preceded
by an LLM reason node, so every one has a reasoner. A posture policy asks a
deterministic question of observed configuration ("is BitLocker on?") and has
no reasoner by design — hence its own map, and its own routes. The two
baseline *remediation* gates (`wf-010`, `wf-011`) do sit in `data.ts`, because
deciding whether a failed baseline is genuine drift or a staged rollout is a
real judgment.

Fail-closed carries over unchanged: `POST /baselines/evaluate` denies when the
supplied context is missing any of the policy's evidence fields, and a policy
nobody has evaluated reads `unproven`, never `compliant`.

106 of the 183 catalog items are currently claimed by a posture policy; the
other 77 are reported as `unmapped` rather than counted as covered. Control
mappings are NIST SP 800-53 R5, ISO/IEC 27001:2022 Annex A, DORA and NIS2. CIS
benchmark numbers are deliberately **not** asserted even though
`policy/security-baseline-requirements.md` asks for them — pinning a baseline
to a CIS control number without the benchmark to hand produces a citation that
looks authoritative and isn't.

Evidence today is caller-supplied attestation, not observation: there is no
Microsoft Graph connector yet, which is why every evaluation writes the exact
context it was given to the audit trail. See the connector roadmap in
`policy/security-baseline-requirements.md`.

## SecOps bridge

After every `POST /runs`, `src/soc-monitor-bridge.ts` flattens the `RunResult`
into the `WorkflowResult` shape `secops/soc-monitor/backend/app/models/schemas.py`
already defines, and pushes it to `SOC_MONITOR_INGEST_URL` +
`/ingest/torq/workflow-result` (fire-and-forget via `waitUntil`, never fails or
slows down the run). No-op if `SOC_MONITOR_INGEST_URL` isn't set — which is the
current default, since soc-monitor's own deployment isn't live yet. This is
results-out telemetry only; see `memory.md`'s 2026-07-23 entry for what's still
open (tenant ID, correlation ID, indicators feeding back in as trigger context).

## Council escalation bridge

When a workflow's gate denies its action (`halted: true` on the `RunResult`),
`src/council-bridge.ts` builds a structured escalation query — workflow name,
the triage decision/rationale, and the gate's deny reason — and posts it to
`services/council-api`'s `POST /council/deliberate`. The council's synthesis,
consensus score, and verification score come back attached to the `/runs`
response as `council_escalation`, with `gate_authorized` set only when
`consensus_score >= 0.7 AND verification_score >= 0.7` — the same threshold
`governance.council.auto_publish_v1` uses to auto-authorize on council-api's
own side. This is advisory only: the halted run's gate decision and audit
record are unchanged either way, so a council-api outage or a low-confidence
deliberation never blocks or masks the underlying deny. No-op if
`COUNCIL_API_URL` isn't set.

## API

Same shape as every other engine service: `GET /health`,
`POST /workflows/compile`, `GET/POST /workflows`, `GET /policies`,
`GET /reasoners`, `POST /decisions`, `POST /runs`, `GET /audit`,
`GET /compliance`. See `services/README.md` for the full route table.

Baselines add:

| Route | Returns |
|---|---|
| `GET /baselines` | the catalog, filterable by `product`, `platform`, `policy_ref`, `q`, `unmapped=true` |
| `GET /baselines/summary` | totals, per-product coverage, framework coverage |
| `GET /baselines/posture` | one row per posture policy: `compliant` / `violation` / `drift` / `unproven`, from this tenant's audit trail |
| `GET /baselines/compliance` | the baseline layer's controls, aged by the same drift machinery as `/compliance` |
| `GET /baselines/policies` | the posture policies with the catalog items backing each |
| `GET /baselines/:id` | one catalog item and the policies that gate it |
| `POST /baselines/evaluate` | evaluates `{policy_ref, context}` fail-closed and writes the verdict to the audit trail |

`/baselines` is routed to this service from both the `secops` and `deceng`
frontend Workers (`SECOPS_API` service binding) — the SecOps dashboard is
otherwise served entirely by `secops-portal`, and the canvas is otherwise
entirely in-memory.

## Local development

```bash
cd services/secops-api
npm install
npm run dev
npm run typecheck
```

## Deploy

```bash
npm run deploy
```

Wired into CI: `.github/workflows/deploy-workers.yml` deploys this (and the
other six Worker services) on every push touching `services/*-api/**`.
