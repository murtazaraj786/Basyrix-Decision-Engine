# Threat Intelligence Platform Blueprint

## Goal

Build an internal platform with capabilities similar to commercial threat-intel and malware triage systems, integrated with your SOC operations.

## Core Product Capabilities

- Intake: ingest files, URLs, hashes, email artifacts, and endpoint alerts.
- Detonation orchestration: trigger sandbox runs and track execution state.
- Static and behavioral analysis: map observables, techniques, and confidence.
- Knowledge model: actor, malware family, campaign, infrastructure, and victimology entities.
- Correlation graph: link incidents to historical observables and campaigns.
- Prioritization engine: risk, confidence, and business-impact scoring.
- SOC export: case push into SIEM/SOAR with bi-directional status updates.

## External Feed Strategy

- Treat external vendors (for example dark-web/brand monitoring sources) as signal providers.
- Normalize external alerts into your internal submission schema.
- Keep sandbox detonation, scoring, and triage logic owned by your platform.

## Reference Internal Components

- `triage-api`: case lifecycle, workflow state, and analyst actions.
- `intel-engine`: enrichment, scoring, and entity resolution.
- `graph-store`: relationships among IOCs, actors, campaigns, and incidents.
- `feed-connectors`: ingestion from internal logs, honeypots, and approved external feeds.
- `soc-bridge`: connectors for Sentinel, Splunk, Elastic, or custom SOAR.

## Data Model Starter

- Submission: id, source, artifact type, hash, submitter, timestamps.
- Analysis: static findings, dynamic findings, tags, MITRE techniques.
- Intelligence: confidence, campaign hint, actor hypotheses, links.
- Case: severity, status, owner, SLA, playbook, disposition.

## Build Phases

1. Phase 1: Triage portal + SOC webhook export.
2. Phase 2: Detonation orchestrator and artifact vault.
3. Phase 3: Graph correlation and actor/campaign clustering.
4. Phase 4: Analyst workbench, search, hunt pivots, and feedback learning.

## Security Constraints

- Keep malware artifacts in isolated storage and compute only.
- Enforce RBAC and auditable analyst actions.
- Sign and version intelligence decisions for traceability.
- Do not permit unapproved outbound enrichment channels.
