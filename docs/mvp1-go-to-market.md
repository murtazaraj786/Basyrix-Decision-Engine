## 17 November 2026 product expansion (feature branch)

Basyrix connects device evidence, AI browser policy events, third-party logs and alerts with governed
SecOps triage and response. Atlas turns investigations into downloadable detection files and, for paid
roles, customer-authenticated Azure deployments of disabled Sentinel rules. A community marketplace
adds 100 curated setup recipes and author-owned pages for versioned integrations, detections, hunts,
parsers, policies, dashboards, playbooks, packs and runbooks. Community installation pins content;
it never executes unreviewed code.

Commercial packaging: free/public discovery and entitled generation/download; paid Atlas deployment;
enterprise connector management and SecOps workflows. Existing administrator-granted entitlements
apply. Payment checkout is not added in this rollout. Endpoint/browser previews, D1 pilot quotas,
KQL subset limits and live provider/signing prerequisites must remain visible in sales material.
See [rollout coverage](community-atlas-rollout.md). Features on the draft branch are not production
availability claims. The full EDR/enterprise data-lake goal still requires measured scale, platform
coverage and independent operational validation.

# Basyrix MVP 1 — SecOps Decision Engine

Last updated: 2026-07-12

## Decision

The primary go-to-market product is **Basyrix Decision Engine SecOps**.

MVP 1 is an AI-assisted, governed operations layer for security teams. It is designed to reduce alert fatigue, repetitive triage, cognitive load, and burnout. It does not replace SecOps analysts, Sentinel, Defender XDR, SOAR, case-management, threat-intelligence, or sandbox products.

The wider Basyrix platform remains relevant, but DataOps, FinOps, GovernanceOps, and broader infrastructure intelligence must not delay the SecOps launch.

## Customer promise

> Reduce the noise. Add the context. Automate the toil. Keep people in control.

Basyrix should turn noisy security signals into prioritised, evidence-backed operational situations and safely route the next action.

The core experience is:

```text
alert / event / suspicious artefact
  -> deduplicate and correlate
  -> enrich with identity, asset, threat-intelligence, and sandbox context
  -> AI summary, prioritisation, and recommended next action
  -> deterministic policy gate
  -> human approval where required
  -> Hyper Automation workflow
  -> audit and compliance evidence
```

## MVP 1 components

MVP 1 uses the capabilities already present in this repository:

1. **SecOps Decision Engine**
   - Reasoning nodes
   - Fail-closed policy gates
   - Gated actions
   - Workflow execution
   - D1 audit and compliance status

2. **Basyrix Hyper Automation**
   - Visual authoring of governed workflows
   - Trigger, reason, condition, gate, action, and audit nodes
   - Simulation against the live SecOps engine
   - Reusable workflow templates

3. **Threat Intelligence / SecOps**
   - Torq-curated event ingestion
   - MISP synchronisation and known-feed import
   - Analyst workbench and queues
   - Workflow-health visibility

4. **Basyrix Sandbox**
   - File and URL submission
   - Normalised verdicts and evidence
   - IOC extraction
   - Analyst-approved publishing and response paths

5. **Compliance evidence**
   - Decision rationale
   - Policy result
   - Approval record
   - Action result
   - Control mapping
   - Complete evidence chain per investigation

6. **AI reasoning and AI governance**
   - AI is part of MVP 1, not a later add-on.
   - AI correlates, summarises, prioritises, generates hunting queries, and recommends next steps.
   - AI does not independently authorise consequential actions.
   - Every AI-assisted decision must retain model/provider, prompt or reasoner version, bounded context sources, output, confidence, rationale, policy result, human approval state, and final action outcome.

## AI Ops direction inside MVP 1

AI Ops is represented in MVP 1 through an **AI governance evidence layer**, not a separate launch product.

The initial AI governance surface must show:

- Which model or provider was used
- Which reasoner configuration and prompt version were used
- Which evidence sources were supplied
- What the AI recommended
- Confidence and rationale
- Which deterministic policy evaluated the recommendation
- Whether a human approved or rejected it
- Which action ran
- The final result and audit record

This creates the governance foundation for increasingly autonomous AI systems and future agentic operations. Avoid unsupported claims that Basyrix controls or predicts AGI. The defensible message is that Basyrix provides policy, approval, provenance, and evidence controls that remain necessary as AI systems become more capable and autonomous.

## Golden-path use cases

### 1. Alert fatigue reduction

Input: curated Sentinel, Defender, or Torq alerts.

Basyrix:

- Groups related signals into one operational situation
- Removes duplicates
- Adds TI, identity, asset, and case context
- Produces a concise AI investigation summary
- Recommends severity and next steps
- Tracks analyst time saved and alert-reduction metrics

### 2. Compromised identity response

Input: suspicious sign-in, impossible travel, OIDC token reuse, leaked credential, or information-stealer signal.

Basyrix:

- Enriches identity and authentication evidence
- Uses AI to assess likely compromise with rationale and calibrated confidence
- Applies a deterministic response policy
- Requests approval where configured
- Simulates or performs approved session/token revocation through an adapter
- Notifies the SOC and updates a case
- Writes compliance evidence

### 3. Phishing and malware triage

Input: suspicious URL, file, hash, email artefact, or alert.

Basyrix:

- Submits the artefact to the sandbox
- Normalises the verdict and extracts IOCs
- Correlates with MISP and customer telemetry
- Produces an AI analyst summary and hunting queries
- Routes block, publish, investigate, or close actions through policy and approval
- Records the complete evidence chain

## MVP 1 product boundary

### Required for launch

- One supported Microsoft security path: Sentinel and/or Defender XDR
- Torq webhook/event ingestion
- MISP enrichment
- Sandbox URL and file flow
- AI summary and KQL suggestion
- One fully working governed response workflow
- Persistent investigation and audit records
- Entra ID authentication
- Role-based access control
- Customer/tenant scoping
- Human approval for high-impact actions
- Compliance-evidence view and export
- Operational-relief metrics

### Explicit non-goals

Do not delay MVP 1 for:

- A replacement SIEM, SOAR, EDR, ITSM, CMDB, or vulnerability scanner
- Full dark-web crawling
- Universal multicloud and on-premises discovery agents
- Autonomous destructive response
- Every security-product connector
- DataOps, FinOps, or general CloudOps user interfaces
- A separate standalone AI Ops product
- A broad connector marketplace
- Full visual support for every DSL feature

## Launch metrics

The product must report customer-facing outcomes:

- Raw alerts received
- Alerts deduplicated or grouped
- Actionable situations created
- Investigations automatically enriched
- Median time to context
- Analyst minutes saved
- Manual handoffs removed
- Mean time to acknowledgement
- Mean time to resolution
- After-hours escalations reduced
- Low-risk tasks automated
- High-risk actions approval-gated
- Compliance evidence generated automatically

## Ordered implementation TODO

### P0 — Golden path and production boundary

- [x] Define one canonical `OperationalSituation` schema linking alerts, entities, IOCs, assets, sandbox jobs, workflows, AI decisions, cases, and audit records.
      (2026-09-15: `secops/soc-monitor/worker/src/situations.ts` -- tenant-scoped, `id` doubles as
      `correlation_id`, links alerts/indicators/workflow results/Council reviews/decision audit ids/
      case, with explainable `grouping_reasons`. Persisted in the portal's `situations` D1 table.
      Assets and sandbox jobs are not yet linked because neither is stored anywhere yet.)
- [x] Complete the SecOps dashboard to Decision Engine bridge using correlation IDs and tenant IDs.
      (2026-07-24: results-out carries tenant_id and correlation_id from secops-api into the
      SecOps dashboard ingest payload, see services/secops-api/src/soc-monitor-bridge.ts.
      2026-09-15: situations-out -- `POST /situations/:id/decide` and `/run` call secops-api with
      the situation id as `x-correlation-id`; the audit id links back, and the workflow result
      secops-api pushes links itself on arrival. Still open: no indicators-in bridge, and no case
      record yet.)
- [x] Add a bounded AI context-packet builder for a selected alert/situation.
      (2026-09-15: `secops/soc-monitor/worker/src/situation-bridge.ts` `buildContextPacket` --
      capped lists, clipped text, `source_ids`/`bounds`/`truncated` recorded; served at
      `GET /situations/:id/context-packet` and used for Council situation reviews.)
- [ ] Implement AI alert summary, prioritisation, KQL suggestion, and next-action recommendation.
      (2026-09-15: Council triage of a whole situation exists via `POST /situations/:id/council-review`
      and feeds `triage` into the policy context. A single-model summary/KQL/next-action step
      with a structured output schema is still to build.)
- [ ] Persist AI provenance: provider/model, reasoner version, prompt version, context-source IDs, output, confidence, rationale, and timestamps.
      (2026-09-15: context-source ids, bounds, packet version, output, scores and timestamps are
      persisted on situation Council reviews. Provider/model per member and prompt version are
      inside council-api's session record, not yet copied onto the review row.)
- [ ] Build the compromised-identity golden workflow end to end.
- [ ] Connect a safe containment adapter in simulation or approval-required mode.
- [ ] Persist policy, approval, execution, and compliance evidence under one investigation ID.
- [ ] Add Entra ID authentication, RBAC, and tenant scoping to the SecOps/API boundary. API-key tenant/RBAC enforcement exists as an interim boundary; Entra ID is still required for pilot readiness.
- [ ] Validate sandbox deployment status and enforce malware-safe file handling.
- [ ] Add CI and deployment coverage for SecOps and Sandbox. Core CI/deploy workflows now cover SecOps dashboard and Worker services; sandbox deployment validation remains open.
- [ ] Add end-to-end tests for the complete golden path.

### P1 — Analyst experience and measurable relief

- [x] Replace dashboard-only framing with an operational-situation queue.
      (2026-09-15: Situations tab in `app/monitor.html` -- grouped queue with relief tiles,
      status actions, Ask Council, Evaluate policy, and an expandable evidence/grouping-reason
      panel. Overview shows the relief tiles too.)
- [ ] Add investigation detail with evidence, AI summary, recommended actions, approval state, and audit timeline.
      (2026-09-15: evidence and grouping reasons render inline in the queue; a dedicated
      investigation page with approval state and the engine's audit timeline is still open.)
- [ ] Add Hyper Automation templates for compromised identity and phishing/malware triage.
- [ ] Add alert grouping and duplicate suppression with explainable grouping reasons.
- [ ] Add compliance-evidence view and export.
- [ ] Add AI governance/provenance view.
- [ ] Add operational-relief metrics and a pilot results report.
- [ ] Add customer-safe notification and case-note drafting.

### P2 — Pilot readiness

- [ ] Add customer onboarding and connector configuration flow.
- [ ] Add secrets management and signed webhook validation.
- [ ] Add rate limits, structured logs, health checks, and failure visibility.
- [ ] Add tenant isolation tests.
- [ ] Add a synthetic demo tenant with realistic Sentinel/Defender, TI, and sandbox data.
- [ ] Produce one-click demo scripts for identity compromise and phishing triage.
- [ ] Update the production marketing site around the SecOps Decision Engine proposition.
- [ ] Create pilot documentation, data-handling terms, and deployment runbook.

### P3 — After the first pilots

- [ ] Add continuous credential-leak and brand-impersonation monitoring as an optional feed.
- [ ] Expand Defender, Sentinel, ServiceNow/Halo, and additional SOAR adapters.
- [ ] Add MSSP multi-tenancy and white-labelling.
- [ ] Add further governed workflow templates based on measured analyst toil.
- [ ] Turn AI governance evidence into a broader AI Ops product surface.

## Launch acceptance criteria

MVP 1 is launchable when a pilot customer can:

1. Authenticate and access only its own tenant.
2. Ingest a real or representative Sentinel/Defender/Torq alert.
3. See related alerts grouped into an operational situation.
4. Receive an evidence-bounded AI summary, confidence, rationale, KQL, and recommended action.
5. Run the recommendation through a deterministic policy gate.
6. Approve or reject a consequential action.
7. Execute or simulate the approved workflow through Hyper Automation.
8. See the sandbox/TI evidence where applicable.
9. Review a complete audit and compliance-evidence timeline.
10. See measurable alert reduction and analyst-time savings.

## Go-to-market statement

> Basyrix Decision Engine SecOps reduces security alert fatigue and repetitive investigation work. It combines AI-assisted reasoning with deterministic policy gates, human approvals, Hyper Automation, threat intelligence, sandbox evidence, and compliance-ready audit trails.

Supporting line:

> Automate the toil. Amplify the team.
