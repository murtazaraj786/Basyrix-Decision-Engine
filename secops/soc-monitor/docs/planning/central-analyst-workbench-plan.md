# SOC Monitor Central Analyst Workbench Plan

## Vision

SOC Monitor should evolve from a dashboard into a central analyst workbench: a single pane where SOC analysts can see alerts, triage investigations, ask security questions, launch workflows, review threat intelligence, manage cases, and submit suspicious files, URLs, or artefacts into the Azure red-network sandbox environment.

The platform should not replace Microsoft Sentinel, Defender XDR, Torq, MISP, ServiceNow, Halo, Cyble, or vulnerability tooling. Instead, it should act as the analyst-facing fusion layer that pulls curated, high-value outputs into one workflow-driven experience.

## Core Principles

- Torq remains the primary SOAR and workflow control plane.
- SOC Monitor becomes the central analyst workspace and decision surface.
- Alerts should arrive already enriched where possible, not as raw noisy telemetry.
- Analyst actions should be auditable and routed through approved workflow paths.
- AI should support triage, summarisation, investigation, query generation, and runbook guidance, but not perform destructive actions without approval.
- Sandbox integrations should start as placeholders and mature into full detonation and analysis workflows.
- The system must support multi-customer separation from the beginning, even if the MVP uses one demo customer.

---

## Target Platform Capabilities

### 1. Analyst Central Pane

This is the main SOC operations screen. It should show the analyst everything needed to understand and act on security activity without jumping between portals unnecessarily.

Initial modules:

- Alert queue
- Incident queue
- Case queue
- Threat intelligence feed
- IOC feed
- Vulnerability and exposure queue
- Workflow health
- Sandbox submissions
- AI assistant panel
- Analyst action history

Future modules:

- Customer health overview
- SLA and queue ageing
- Detection engineering recommendations
- Hunt workspace
- Executive reporting pack generator
- Customer-specific dashboards

### 2. Alert Intake and Triage

Alerts should populate into SOC Monitor from curated sources.

Primary sources:

- Microsoft Sentinel incidents and alerts
- Microsoft Defender XDR incidents and alerts
- Torq curated workflow outputs
- MISP correlated indicators
- Cyble threat intelligence outputs
- Fortra vulnerability/exposure outputs
- ServiceNow or Halo case records
- Sandbox verdicts

MVP alert fields:

- alert_id
- customer_id
- source_system
- title
- description
- severity
- confidence
- status
- assigned_to
- created_at
- updated_at
- source_url
- entities
- linked_iocs
- linked_assets
- linked_cases
- linked_workflows
- linked_sandbox_jobs

Useful statuses:

- new
- triaging
- waiting_for_customer
- escalated
- contained
- false_positive
- closed

Useful analyst actions:

- assign
- acknowledge
- escalate
- suppress
- link_to_case
- send_to_sandbox
- ask_ai
- create_torq_action
- add_note
- close

### 3. Case Management Layer

SOC Monitor should not become a full ITSM replacement. Cases should sync with existing systems.

Initial integrations:

- ServiceNow
- Halo
- Torq workflow result records

SOC Monitor should show:

- open cases
- linked alerts
- linked IOCs
- linked assets
- owner
- SLA age
- customer notes
- escalation status
- next action

Actions should ideally route through Torq, ServiceNow, or Halo rather than writing directly to multiple systems independently.

### 4. Security AI Chatbot

The chatbot should be a security AI assistant embedded in the analyst workbench.

Primary use cases:

- Summarise an alert or incident.
- Explain why an alert matters.
- Generate KQL for Sentinel or Defender hunting.
- Generate Sigma-style detection logic ideas.
- Suggest triage steps based on runbooks.
- Summarise related IOCs and threat intelligence.
- Explain MISP/Cyble context in analyst-friendly language.
- Recommend whether to submit an artefact to sandbox.
- Draft customer-facing incident updates.
- Draft ServiceNow or Halo work notes.
- Assist with detection tuning recommendations.
- Explain Torq workflow failures.

The assistant should have access to controlled context only:

- Selected alert details
- Related incidents
- Linked IOCs
- Related MISP events
- Sandbox results
- Customer metadata
- Approved runbooks
- Detection engineering notes
- Previous case notes, where allowed

The assistant must not:

- Execute destructive actions directly.
- Exfiltrate customer data across tenants.
- Reveal secrets or API keys.
- Submit artefacts externally without an analyst approval step.
- Make final incident closure decisions without analyst confirmation.

Recommended pattern:

1. Analyst selects an alert.
2. SOC Monitor builds a bounded context packet.
3. AI assistant summarises and recommends next steps.
4. Analyst chooses an action.
5. Action is executed through Torq or an approved backend endpoint.
6. Full audit event is written.

Initial AI endpoints to plan:

- POST /ai/chat
- POST /ai/alert-summary
- POST /ai/kql-suggest
- POST /ai/runbook-guidance
- POST /ai/customer-update-draft

Initial AI data model:

- chat_session_id
- customer_id
- analyst_id
- linked_alert_id
- linked_case_id
- messages
- context_sources
- created_at
- updated_at
- audit_status

### 5. Azure Red-Network Sandbox Integration

The Azure red-network sandbox should be represented from the beginning, even while the environment is still being developed.

Purpose:

- Detonate suspicious files.
- Analyse suspicious URLs.
- Inspect phishing artefacts.
- Capture network indicators.
- Capture process, registry, file, DNS, HTTP, and behavioural telemetry.
- Return a verdict and analyst-readable summary.
- Feed new IOCs back into MISP/Torq/SOC Monitor.

Initial placeholder modules:

- Sandbox status panel
- Sandbox submissions queue
- Sandbox job detail page
- Sandbox verdict badge on alerts
- Sandbox artefact history
- Sandbox IOC extraction placeholder
- Sandbox-to-MISP publishing placeholder
- Sandbox-to-Torq workflow callback placeholder

Initial sandbox job fields:

- sandbox_job_id
- customer_id
- submitted_by
- submitted_at
- artefact_type
- artefact_name
- artefact_hash
- url
- source_alert_id
- source_case_id
- status
- verdict
- risk_score
- environment_profile
- network_profile
- report_url
- extracted_iocs
- behaviour_summary
- error_message

Useful statuses:

- queued
- provisioning
- running
- analysing
- completed
- failed
- cancelled

Useful verdicts:

- unknown
- benign
- suspicious
- malicious
- inconclusive

Initial sandbox endpoints to plan:

- GET /sandbox/status
- GET /sandbox/jobs
- GET /sandbox/jobs/{job_id}
- POST /sandbox/submit-url
- POST /sandbox/submit-file
- POST /sandbox/jobs/{job_id}/cancel
- POST /sandbox/jobs/{job_id}/publish-iocs
- POST /sandbox/jobs/{job_id}/create-case-note

Placeholder integration flow:

1. Analyst opens an alert.
2. Analyst selects Submit to Sandbox.
3. SOC Monitor creates a sandbox job record.
4. Torq workflow receives the job request.
5. Azure red-network sandbox detonates the artefact.
6. Sandbox returns status, verdict, report, and extracted IOCs.
7. SOC Monitor links the result back to the alert and case.
8. Analyst reviews AI-generated summary.
9. Analyst approves IOC publishing to MISP or case note update.

### 6. Torq Integration Role

Torq should remain the automation spine.

Torq should handle:

- Alert enrichment workflows
- Sandbox submission workflows
- Case update workflows
- IOC publishing workflows
- Customer notification workflows
- Isolation or containment workflow requests
- Approval gates
- Workflow status callbacks

SOC Monitor should handle:

- Analyst user experience
- Unified work queue
- Context display
- AI assistant panel
- Audit trail
- Action initiation
- Result visibility

### 7. Threat Intelligence and MISP Layer

Current MISP support should be expanded into a proper intelligence layer.

Planned capabilities:

- View live indicators
- Search indicators
- Link indicators to alerts
- Link indicators to sandbox verdicts
- Show feed source counts
- Expire stale indicators
- Publish analyst-approved sandbox IOCs back to MISP
- Show related MISP event metadata
- Support MISP object relationships later

### 8. Data Architecture

The MVP currently uses an in-memory store. The workbench should move to persistent storage.

Recommended database entities:

- customers
- analysts
- alerts
- incidents
- cases
- indicators
- indicator_observations
- workflow_results
- sandbox_jobs
- sandbox_artifacts
- sandbox_iocs
- ai_chat_sessions
- ai_messages
- audit_events
- integrations
- runbooks

### 9. Backend API Areas

Recommended route groups:

- /health
- /version
- /dashboard
- /alerts
- /incidents
- /cases
- /indicators
- /workflows
- /sandbox
- /ai
- /actions
- /customers
- /audit
- /integrations/misp
- /integrations/torq
- /integrations/sentinel
- /integrations/defender
- /integrations/servicenow
- /integrations/halo

### 10. Frontend Pages and Panels

Recommended frontend structure:

- Central workbench
- Alert detail drawer
- Incident detail drawer
- Case detail drawer
- IOC feed page
- Sandbox page
- Sandbox job detail page
- AI assistant side panel
- Workflow health page
- Customer overview page
- Admin integration settings page

### 11. Security and Governance Requirements

Required before production:

- Entra ID authentication
- Role-based access control
- Customer/tenant scoping
- Audit logging for all analyst actions
- No default API keys
- No placeholder secrets in runtime config
- Signed webhook validation where possible
- Rate limiting on ingest and AI endpoints
- Input validation for URL/file submissions
- Malware-safe file handling path
- Storage encryption
- Clear separation between sandbox artefact storage and analyst UI
- Approval gates for containment and IOC publishing

Suggested roles:

- SOC Analyst L1
- SOC Analyst L2
- SOC Lead
- Detection Engineer
- Platform Admin
- Read Only / Customer Viewer

### 12. MVP Build Phases

#### Phase 1: Workbench Foundation

- Rename product framing from dashboard to central analyst workbench.
- Add alert model and alert queue endpoints.
- Add alert detail panel in frontend.
- Add persistent database.
- Add audit event model.
- Keep current dashboard as summary widgets.

#### Phase 2: Torq-Centred Alert Flow

- Add Torq curated alert ingestion.
- Add Torq workflow result linking.
- Add analyst actions routed through Torq.
- Add workflow health improvements.
- Add runbook links.

#### Phase 3: Security AI Assistant

- Add AI chat placeholder UI.
- Add backend AI route placeholders.
- Add context packet builder for selected alerts.
- Add alert summary and KQL suggestion flows.
- Add audit logging for AI prompts and outputs.

#### Phase 4: Azure Red-Network Sandbox Placeholders

- Add sandbox models.
- Add sandbox queue page.
- Add submit URL/file placeholder endpoints.
- Add sandbox job status placeholder.
- Add sandbox verdict badge on alerts.
- Add Torq callback placeholder.

#### Phase 5: Intelligence Fusion

- Expand MISP integration.
- Add IOC-to-alert linking.
- Add sandbox IOC extraction placeholder.
- Add publish-to-MISP approval flow.
- Add Cyble/Fortra curated output placeholders.

#### Phase 6: Production Hardening

- Add Entra ID authentication.
- Add RBAC.
- Add database migrations.
- Add CI/CD.
- Add unit and integration tests.
- Add observability and structured logging.
- Add customer/tenant isolation tests.

### 13. Immediate Repo Tasks

Recommended next commits:

1. Add alert schemas and in-memory alert store methods.
2. Add /alerts endpoints.
3. Add sandbox schemas and placeholder endpoints.
4. Add /ai placeholder endpoints.
5. Refactor backend routes out of main.py.
6. Update frontend tabs to include Alert Queue and Sandbox.
7. Remove frontend-triggered MISP sync from the refresh loop.
8. Add CI workflow for backend and frontend build.
9. Add pytest tests for auth, alert ingest, indicator dedupe, and sandbox placeholders.
10. Update README to describe SOC Monitor as a central analyst workbench, not only a dashboard.

---

## Copilot Build Prompt

Use this prompt with GitHub Copilot or a coding agent:

```text
You are helping build SOC Monitor, a central SOC analyst workbench. This is not just a dashboard. It is a single analyst pane for alerts, incidents, cases, threat intelligence, Torq workflow actions, security AI assistance, and Azure red-network sandbox detonation placeholders.

Current stack:
- Backend: FastAPI, Pydantic
- Frontend: React, TypeScript, Vite
- Current integrations: MISP skeleton, Torq ingest skeleton

Build the next MVP slice:
1. Add backend schemas for Alert, AlertEntity, AlertNote, SandboxJob, AiChatRequest, AiChatResponse, and AuditEvent.
2. Add /alerts endpoints for list, get by id, create/update via ingest, assign, acknowledge, add note, and link sandbox job.
3. Add /sandbox placeholder endpoints for status, list jobs, get job, submit URL, submit file metadata, cancel job, and publish IOCs placeholder.
4. Add /ai placeholder endpoints for chat, alert summary, KQL suggestion, runbook guidance, and customer update draft. These should return deterministic placeholder responses for now.
5. Add audit logging for analyst actions.
6. Update frontend to include Alert Queue, Alert Detail, Sandbox Queue, and AI Assistant side panel placeholders.
7. Do not let the frontend trigger MISP sync. Frontend should only read dashboard and indicator data.
8. Keep all destructive actions as queued placeholders. Do not implement containment or external publishing directly.
9. Add tests for alert creation, sandbox submission placeholder, AI placeholder, and API key auth failure.
10. Keep customer_id on all alert, case, sandbox, AI, and audit records for future multi-tenant support.
```
