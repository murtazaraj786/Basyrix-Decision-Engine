# Basyrix: turning repeatable consulting delivery into governed software

Research date: 13 October 2026. The five-firm comparison uses Deloitte, PwC, EY, KPMG and Accenture as requested. This is the Big Four plus Accenture, not a formal ranking of the world's five largest consulting firms.

## Recommendation

Expand the Basyrix enterprise proposition into governed business operations. Sell defined workflow outcomes to department owners using their existing systems. Start with procurement and finance administration, then add HR operations, data operations, project delivery and customer operations. Keep consumer SpyShield and family safety product journeys separate.

The product proposition is: Basyrix connects business records, checks the evidence, proposes the next step, applies company policy, routes approval, prepares an action and measures the result.

This is an expansion hypothesis, not validated demand or a claim that the existing platform already delivers the full offer. A new name, Basyrix Business Operations, is proposed rather than established branding.

## What the firms offer

| Firm | Published services relevant to this opportunity | Basyrix opportunity inferred from those services |
| --- | --- | --- |
| Deloitte | Operate spans finance, IT, operations, tax, HR, legal, sales/marketing, supply chain, risk and cyber; includes ongoing data/AI services and application/cloud management [1] | Automate repeatable operating routines and maintain evidence between periodic advisory engagements |
| PwC | Business-function managed services covering tax, legal, HR and finance; technology and risk/regulatory services [2] | Productise reporting, document collection, workflow coordination and exception handling |
| EY | Managed finance/accounting and other functions; supply-chain work across planning, sourcing, manufacturing, delivery and improvement [3,4] | Supplier onboarding, purchase-order exceptions, deadline tracking and operational improvement work queues |
| KPMG | Managed risk/compliance and economic-crime operations; AI workforce opportunity assessment and upskilling [5,6] | Evidence collection, reviewer workflows, AI rollout tracking and role-specific training |
| Accenture | Finance, digital core, customer growth, supply chain/engineering and talent; procurement services include source-to-contract and procure-to-pay [7,8] | Governed orchestration across ERP, CRM and workplace tools, starting with one repeatable process |

These firms already use AI, proprietary platforms and automation. It would be misleading to position Basyrix as competing with firms that only produce slides. Accenture also describes new cross-functional AI products spanning supply chain, finance, operations and marketing [9].

Proposed differentiation: a narrower standardised scope, visible policy and evidence, a bounded setup fee, clear subscription limits, and measurable results for smaller organisations. Actual cost advantage, implementation speed and accuracy must be demonstrated. No consultancy rate cards, customer contracts or independent product benchmarks were reviewed.

## Broad opportunity map

The build priorities below are product judgments based on repeatability, measurable outcomes, data availability and integration burden. They are not market-size estimates.

| Service line | Work Basyrix could perform | Buyer and outcome | Build priority |
| --- | --- | --- | --- |
| Procurement | Supplier document collection, onboarding gates, purchase exceptions, renewal reminders, quote comparison | Procurement lead: fewer incomplete records and missed deadlines | First |
| Finance operations | Invoice/order/receipt checks, duplicate review, overdue-receivable task preparation, close-checklist evidence | Finance controller: reduced manual review time and clear exceptions | First |
| HR operations | Onboarding/offboarding checklists, policy acknowledgement, manager tasks and training assignment | People operations lead: completed tasks by start/end date | Next |
| Data and reporting | Data-quality checks, freshness/lineage, scheduled evidence-backed management reports | Data lead/CFO: less report preparation and fewer stale inputs | Next |
| Transformation and PMO | Milestone collection, dependency tracking, change requests, decision logs, benefits tracking | Programme lead/COO: visible delivery status and accountable benefits | Next |
| Customer operations | Case summaries, SLA routing, draft replies and escalation evidence | Service lead: quicker resolution with reviewed communications | Next |
| Cloud and technology | Inventory, spend review, migration readiness, approved configuration plans | IT lead: measurable operational improvements | Reuse/extend after workflow proof |
| AI adoption | Workflow assessment, approved model routing, usage/cost tracking and evaluation | COO/AI lead: controlled rollout with verified outcomes | Shared platform capability |
| Risk and compliance | Control evidence, exception ownership, review schedules and audit preparation | Risk lead: fresher evidence and less collection toil | Add a bounded pack |
| Legal and tax operations | Obligation/deadline extraction, document preparation, source-linked reviewer packs | Legal/tax operations: reduced administrative effort | Later with domain partners |
| Supply chain | Supplier delay exceptions, inventory/forecast review and scenario comparison | Operations lead: earlier response to operational exceptions | Later; complex domain/data needs |
| Strategy and transactions | Source-backed research, scenarios, diligence request tracking and document analysis | Leadership/advisers: quicker preparation and traceable evidence | Later; judgment remains with people |

HR automation here is administrative workflow coordination, not automated hiring, dismissal or employee scoring. Legal/tax packs support qualified reviewers rather than make final professional determinations. Those product boundaries are design decisions, not regulatory advice.

## Build one common engine

Each pack uses the same business situation model: tenant, domain, subject, source records, evidence versions, owner, policy, due date, proposed action, required reviewer, execution receipt and outcome.

The lifecycle is intake -> verify evidence -> evaluate -> explain -> approve -> prepare/execute -> reconcile -> measure. Missing or stale evidence routes to a work queue. A changed source record invalidates an approval. Each approval covers a specific action and decision version.

Reuse the existing Basyrix authentication, Council reasoning, Decision Engine concepts and Automation execution where inspection confirms compatibility. Share lifecycle contracts; do not assume the separate existing service-local engines are a single production runtime. Business-facing packs need their own entitlements and department permissions.

The architectural advantage to test is consistent governance across departments. A generic chatbot or a page of dashboards would not deliver that advantage. One supplier case can connect procurement documentation, finance checks, contract ownership and later access provisioning, with clear authority at each step.

## First sale: procurement and finance workflow pilot

Target hypothesis: organisations with a small finance/procurement team, repeat supplier administration and accessible ERP or spreadsheet records. Start with one buyer's problem and one source system. Customer interviews should determine organisation size, sector and exact workflow; these are not known demand signals yet.

The pilot can include supplier onboarding and renewal tracking, with invoice review added once accounting policy and source quality are verified. Sell one bounded workflow first; the starter contains three small packs to show a reusable model, not an obligation to sell all three simultaneously.

Initial ingestion: controlled export/import and an authenticated connector for the first customer's actual tool. Do not promise Xero, Sage, Dynamics, SAP, Oracle, Workday or ServiceNow integration until their adapter is implemented and tested. Avoid replacing the customer's ERP or HRIS.

Pilot outputs: complete source-linked cases, explicit missing items, versioned decisions, an approval queue and proposed tasks. No payments, supplier bank changes or signed renewals in the first pilot.

Suggested pricing experiment: GBP 1,500-3,000 for a fixed 30-day pilot covering one workflow and one source; then test GBP 299-999 monthly by workflow volume and support requirements, with setup quoted separately. These are Basyrix pricing hypotheses, not competitors' prices or validated willingness to pay. Include AI/connector costs, support time and transaction limits before quoting.

Measure manual minutes per comparable case before and during the pilot, median cycle time, reviewer correction rate, evidence completeness, support time and renewal intent. Separate potential savings from approved savings and realised savings. A prepared task does not count as a completed business outcome. Do not equate time saved with cash saved unless actual labour/spend changes support that conclusion.

## Build sequence and acceptance gates

1. Working decision core: three packs, evidence freshness, money/currency validation, tenant context, approval and proposal-only output. Included in this package with automated tests.
2. Repository integration: shared server-side auth, explicit BusinessOps entitlement, D1 tenant isolation, decision versioning, immutable audit storage and atomic transitions. Not implemented in this package.
3. One real adapter and authenticated work queue: source permissions, record versions, ownership and freshness; export/import may bridge initial discovery. Not implemented.
4. Council explanation and safe task preparation: cited source context, model provenance, reviewed output, durable idempotency and reconciliation. Not implemented.
5. Paid design-partner pilot: establish a baseline, deliver the workflow, measure outcomes and confirm the buyer's willingness to renew. Not started.
6. Expand packs using the same lifecycle: HR administration, data/reporting and PMO first; customer operations and specialist packs follow demand.

Production gates: a customer cannot read or approve another tenant's case; an evaluator cannot approve their own proposed task; stale/missing source facts cannot authorise a write; concurrent approvals and retries cannot create duplicate tasks; altered facts revoke old approval; source-linked receipts prove action outcome. Tests in this archive cover only the portable core, not API/database/connector boundaries.

## Research sources

All accessed 13 October 2026. These are firms' own descriptions, which establish offering scope rather than independently prove effectiveness or buyer dissatisfaction.

[1] Deloitte UK, Operate services: https://www.deloitte.com/uk/en/what-we-do/capabilities/operate.html

[2] PwC, Managed services: https://www.pwc.com/gx/en/services/managed-services.html

[3] EY, Managed services: https://www.ey.com/en_gl/services/managed-services

[4] EY, Supply Chain and Operations Managed Services: https://www.ey.com/en_gl/services/managed-services/supply-chain-operations

[5] KPMG UK, Managed services: https://kpmg.com/uk/en/services/consulting/managed-services.html

[6] KPMG UK, AI Workforce: https://kpmg.com/uk/en/services/ai/workforce.html

[7] Accenture, Fiscal 2026 fact sheet: https://newsroom.accenture.com/fact-sheet

[8] Accenture, Procurement Managed Services: https://www.accenture.com/en/services/managed-services/sourcing-procurement

[9] Accenture, AWS Business Group AI products capability: https://newsroom.accenture.com/blogs/2026/accenture-expands-accenture-aws-business-group-with-new-ai-products-capability
