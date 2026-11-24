# Premortem and plan: Basyrix, November 2026

Status: working document. Evidence is taken from `memory.md`, `docs/mvp1-go-to-market.md`, `docs/auth.md` and `CLAUDE.md` as they stand on 2026-11-24. Items marked "last recorded" come from a dated entry that later work may have changed. Verify before acting on them.

## 1. Premortem: it is November 2027 and Basyrix has failed. Why?

Ranked by likelihood times impact.

### 1. The product stopped being one product (highest)

- **Evidence.** `docs/mvp1-go-to-market.md` names one launch product (SecOps Decision Engine) and lists "broad connector marketplace", "every security-product connector", "a separate standalone AI Ops product" and "DataOps, FinOps, or general CloudOps user interfaces" as explicit non-goals. The 100-recipe community marketplace and paid Atlas deployment were merged to `main` on 2026-11-17 (PR #86, merge commit `53ea6aa`), and multi-SIEM Atlas output was added on 2026-11-12. Its own rollout doc says draft-branch features are not production availability claims, and live deployment is not verified. The repo also has Operate (ledgers, HR, ITIL), God's Eye, Labs, post-quantum mail, an Android app, a Rust migration and an EDR track. `CLAUDE.md` lists 15+ surfaces across marketing, Shield, Operate, Mail and Atlas.
- **Why it kills the company.** A solo founder with a 15-surface estate cannot get any one surface to the level a SecOps buyer expects. Each surface is shallow, and the launch product is not demonstrably finished.

### 2. No demand evidence (very high impact, unknown likelihood)

- **Evidence.** The memory file records no design partner, pilot, LOI, pricing or revenue. The only user numbers are "5 accounts" (2026-11-20 read), and the most active outside actor was a pentest bot. `docs/mvp1-go-to-market.md` says "Payment checkout is not added in this rollout". The launch criteria include "a pilot customer can…", and no pilot is named anywhere.
- **Why it kills the company.** The build has been going for months without a single external user asking for it.

### 3. The MVP1 launch checklist is mostly unchecked

- **Evidence.** In `docs/mvp1-go-to-market.md`, the P0 items still open include AI summary and KQL suggestion, persisted AI provenance, the compromised-identity golden workflow end to end, the containment adapter, evidence persistence under one investigation ID, Entra ID auth with RBAC and tenant scoping ("still required for pilot readiness"), sandbox malware-safe handling, and golden-path end-to-end tests. The P2 pilot-readiness items (onboarding, signed webhooks, tenant isolation tests, demo tenant, pilot terms and runbook) are all open.
- **Last recorded.** Torq and MISP ingest keys were "not yet done" (memory entry about SOC monitor ingest, 2026-09). `threatops-api` was "not deployed and not in `deploy-workers.yml`" (2026-08-08 entry). Later entries may have changed this, so check before relying on it.
- **Why it kills the company.** A pilot customer's first question is "does Entra sign-in and tenant isolation work?". The answer today is no.

### 4. Two go-to-markets pulling in opposite directions

- **Evidence.** The consumer Shield family anti-spyware product is served at basyrix.com, while the enterprise SecOps MVP is the stated go-to-market. Shield has its own signup, Turnstile and abuse controls, Android app, browser extension and Windows agent. The Shield agents are unsigned. The `memory.md` entry "Shield agent downloads" (2026-11-20) says "No release has been run yet" and that a code-signing certificate and a Chrome Web Store listing are needed "before general release".
- **Why it hurts.** Consumer anti-spyware carries app-store review, code-signing, stalkerware-law and child-data obligations. Each one is a distraction from the enterprise wedge and a liability if handled badly.

### 5. A security vendor credibility gap

- **Evidence (verified by grep on 2026-11-24).**
  - `marketing/app/atlas/page.tsx:4` says Atlas generates "disabled detections for Sentinel, Splunk, Elastic and Sigma". The `memory.md` entry from 2026-11-12 says the Splunk, Elastic and Sigma output is "covered by string-level tests only: none has been run in Splunk, Kibana or sigma-cli yet". The public page does not say so.
  - `app/mail.html:1059` tells the user that "Verified mail identities use ML-KEM-1024 and ML-DSA-87". Checked 2026-11-24: this branch runs only when `state.encMode === "portal"`, which requires `caps.pqc.enabled` (`app/mail.html:906`). That is false while `MAIL_PQC_ENABLED` is unset, so the copy is not shown in production. It is a latent claim that must be reviewed before the flag is turned on.
  - The enterprise EDR card (`marketing/app/enterprise/enterprise-home.tsx:705`) is correctly marked `live: false`.
  - The repo has caught its own overclaims before (2026-08 incident entries), which helps, but the public copy is where a buyer will test the claims.
- **Why it hurts.** In security sales, one overclaim that a buyer's engineer can disprove in an afternoon ends the deal. Buyers will test whatever is claimed.

### 6. Solo capacity and single-vendor concentration

- **Evidence.** The codebase is one person plus AI assistants. It runs entirely on Cloudflare (Workers, D1, R2, Containers, Turnstile, Access, Email Routing). The memory file records a Containers deploy blocked by token permissions (2026-07-23) and an account that moved from Workers Free to Paid mid-build. The `basyrix.com` zone is on the Free plan (2026-11-17 entry). Several services depend on a single manual secret-setting step ("no tool in any assistant session can set Worker secrets remotely").
- **Why it hurts.** Every feature ships with an operations burden. Running 10+ Workers, auth, mail and a CSPM backlog is more ops than one person can watch, and a Cloudflare account problem stops everything.

### 7. Employment and IP exposure (ask, do not assume)

- **Evidence.** `Ms-Sentinel-As-Code/CLAUDE.md` describes a detection-engineering source of truth for a Microsoft Sentinel SOC estate with about 1,200 onboarded devices and real telemetry. The rules are tuned against that live telemetry, and the repo's own note says the "production" and "live" wording is ambiguous.
- **Why it matters.** If that Sentinel work is done for an employer or client, the detections and tuning may belong to them, and their telemetry cannot be used to build or demo a commercial product. This is a question for the user and their agreements, not something to assume either way.

## 2. What could work

### The wedge

**SecOps alert-fatigue reduction on Microsoft Sentinel (golden path #1 in `docs/mvp1-go-to-market.md`).**

Why this one:
- It is the stated launch product, and it is the only one with a clear buyer (SOC managers) and a measurable outcome (alerts grouped, analyst minutes saved).
- The building blocks already exist in code: correlation and situation grouping (`services/secops-portal/src/situations.ts`), the situations queue in `app/monitor.html`, bounded context packets, Council triage, and the Ms-Sentinel detection library with measured tuning notes.
- It uses the user's domain expertise, which is the moat no one else in this repo has.
- It can be demonstrated with synthetic data first, which avoids the employer-data question for the demo.

**Scope is a single pipeline:** Sentinel incidents in, grouped situation out, AI summary with evidence bounds, human-approved action, audit record. Nothing else.

### What would flip it to Shield

Shield (consumer and family anti-spyware) becomes the first product if, within 60 days of the first demo, Shield shows real organic demand. There is no checkout, so paid conversion cannot be the signal. Use counts the system can already produce: approved Shield accounts per week and week-2 return rate. Proposed thresholds, for the owner to set: at least 10 newly approved accounts per week for 4 consecutive weeks with no paid acquisition, and a week-2 return rate of at least 25%. Confirm the queries exist before relying on them. Until then, Shield stays in maintenance mode and is not marketed.

### Freeze list (do not start these until the wedge has a pilot)

- Operate (ledgers, HR, ITIL, FinOps), DataOps, GovernanceOps, CloudOps
- God's Eye, Labs, the community marketplace and paid Atlas expansion
- Post-quantum mail rollout (keep `MAIL_PQC_ENABLED` off)
- Android and Windows agent releases, Chrome Web Store listing
- Rust migration of other services
- Further connectors beyond Sentinel (Defender, Torq ingest only if a pilot needs it)
- Public copy claiming multi-SIEM support, FIPS, PQ compliance or EDR parity

### 30/60/90 with exit gates

**Days 0 to 30: prove the wedge on synthetic data.**
- Freeze the list above. Freeze means no new features on those surfaces. They stay deployed on `main` and keep getting security and auth fixes, for example the open picomatch advisory GHSA-fc5q-39xc-vjpf (`memory.md`, 2026-11-17). Do not move code off `main`: the deploy matrices and the `--check` CI jobs depend on it.
- Build one end-to-end path: a Sentinel-shaped incident in, the situations queue, AI summary, policy gate, approval, simulated action, audit record. Finish P0 items for this path only.
- Gate: a scripted demo runs from one command on a synthetic tenant, and each step has a passing test.

**Days 31 to 60: make it safe to show a real customer.**
- Entra ID sign-in, RBAC and tenant isolation tests on this path (P2 items).
- Measure relief on real Ms-Sentinel data only after the employer question in section 1.7 is answered. Otherwise use a fictional estate.
- Start design-partner conversations: aim for 10 SOC leads, 3 demos, 1 written pilot intent.
- Gate: a tenant-isolation test suite passes, and the demo uses no undisclosed real data.

**Days 61 to 90: one paid or LOI pilot.**
- Pilot runbook, data-handling terms, and a relief report template (alerts grouped, minutes saved).
- Marketing copy reduced to what is verified. Every claim maps to a test or a measured number.
- Gate: one signed pilot LOI or paid pilot. If none after 90 days, stop the wedge and revisit the premortem.

### Kill and pivot criteria

- No design-partner meeting in 30 days after the demo is ready: the problem framing is wrong, not the build.
- Pilot willing to talk but unwilling to share alert data: the wedge needs a synthetic-first sales motion or it is not sellable.
- Employment terms prohibit the work: stop the commercial track and keep the repo as a personal research project.

## 3. Immediate actions (this week, low-cost)

1. Answer the four questions below. The employment question decides whether the Sentinel wedge can use real telemetry at all.
2. Update the `Last updated` line in `memory.md` (currently 2026-10-05) and the stale `AUDIT.md` (July, refers to other repos). Mark the outdated "not deployed" and "not set" statements with dates.
3. Done 2026-11-24: the Atlas page copy (`marketing/app/atlas/page.tsx`, metadata and body) now says Splunk, Elastic and Sigma files are "checked as text but not yet run in those tools". Marketing lint (0 errors) and tests (8/8) pass, and the design-rules check passes. The PQ copy at `app/mail.html:1059` is gated, see section 1.5.
4. Done 2026-11-24: `memory.md` header date updated, and `AUDIT.md` marked stale.

## 4. Questions for the owner

1. What is the goal: revenue, portfolio, or acquisition? The plan changes a lot between these.
2. How many hours a week can go into this?
3. Which product comes first: the enterprise SecOps wedge above, or Shield?
4. Do your employment or client agreements allow building this, and may any Sentinel telemetry or detection content be used beyond the internal SOC work it came from?
