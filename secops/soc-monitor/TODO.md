# SOC Monitor Build TODO

## MVP 0: Skeleton

- [x] Repository structure.
- [x] README and planning docs.
- [x] Initial schemas for dashboard-event and workflow-result.
- [x] Backend health endpoint.
- [x] Torq dashboard-event ingest endpoint.
- [x] Mock dashboard summary endpoint.
- [x] Frontend React dashboard shell.

## MVP 1: Torq Dashboard Feed

- [ ] Step 1: Create interfacing with MISP for threat intel and IOC feeds.
- [x] Torq workflow-result ingestion and health aggregation.
- [x] Dashboard threats, vulnerabilities, incidents, workflows endpoints.
- [ ] Deduplication and severity mapping hardening.
- [ ] Customer mapping and lifecycle state transitions.

## MVP 2: Threat-Led Vulnerability View

- [ ] Cyble exploited CVE parser.
- [ ] Fortra exposure correlation.
- [ ] Risk scoring module with reasoning output.

## MVP 3: MISP Intelligence Loop

- [ ] MISP lookup and create/update integration paths.
- [ ] IOC duplicate suppression flow.
- [ ] IOC feed page API wiring.

## MVP 4: Sentinel and Defender Enrichment

- [ ] Sentinel incident enrichment model.
- [ ] Defender alert enrichment model.
- [ ] Case summary linking.

## MVP 5: Reporting

- [ ] Executive report export.
- [ ] Customer risk report.
- [ ] Operational metrics report.

## Security and Quality

- [ ] AuthN/AuthZ middleware and customer scoping enforcement.
- [ ] Audit logging coverage for automated actions.
- [ ] Unit and integration test expansion.
- [ ] CI checks for lint, tests, schema validation, and secrets scanning.
