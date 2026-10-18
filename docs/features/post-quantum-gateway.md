# Post-Quantum Cryptographic Gateway — Implementation Brief

Status: design / implementation pending. Isolated feature branch; do not merge into main automatically.

## Objective
Implement an opt-in, independently deployable quantum-resistant transport overlay for legacy application traffic. Preserve compatibility through explicitly authorised fallback profiles and operational rollback. Never describe wrapped legacy cryptography as itself quantum-safe.

## Architecture
- Separate gateway/sidecar service; avoid changes to core application and monolith.
- First milestone: two controlled Linux gateway endpoints protecting a test TCP service, with mutual authentication and end-to-end threat model.
- Use maintained, audited TLS 1.3 libraries supporting the standard hybrid X25519MLKEM768 key agreement; do not implement cryptographic primitives.
- Use authenticated encryption (AES-256-GCM or library-approved AEAD) and secure key management. TLS termination and unprotected hops must be documented.
- Negotiate only authenticated, protocol-supported algorithm sets. No ad hoc double encryption or custom KEM handshake.
- Define per-service policies: pqc-required, hybrid-preferred with allowlisted classical fallback, and explicit legacy exception.
- Fail closed for pqc-required. Never retry weaker algorithms merely because of timeout, handshake failure, certificate errors, or active interference.
- Track fallback approval, expiry, owner, negotiated cipher/group, reasons and audit trail. Authentication strength must not silently downgrade.
- Operational rollback switches to last known-good deployment/configuration via health-gated canary; it must not automatically weaken cryptographic policy.

## Engineering work
1. Inspect repository architecture, package management, CI, security controls and existing feature conventions.
2. Write threat model and protocol compatibility matrix; distinguish key establishment, certificate authentication and data-at-rest.
3. Implement gateway configuration schema and policy validation; reject unsafe downgrade configurations.
4. Implement test gateway with established crypto stack and certificate validation; provide docker-compose local demonstration.
5. Add structured redacted telemetry, Prometheus-style health metrics and SIEM-friendly audit events.
6. Build integration tests: successful hybrid handshake, authorised classical negotiation, strict fail-closed, downgrade simulation, invalid certificates, timeouts, MTU/latency, gateway restart and rollback.
7. Add CI dependency/SBOM, SAST, vulnerability and secret scans, reproducible tests and release gating.
8. Document operational runbook, limitations, rollback and staged rollout. No production enablement without security review.

## Acceptance criteria
- Feature remains isolated on branch; no main changes.
- No home-grown cryptographic primitives.
- PQC-required rejects classical-only connections.
- Approved fallback is explicit, scoped, observable and non-silent.
- No plaintext outside documented trusted termination boundaries.
- Automated tests and CI checks pass before PR review.
- Independent security review required before production use.

## Codex task
Implement this specification in this feature branch. Inspect existing project first, preserve existing behaviour, commit changes in logical units and open a draft PR against main. Do not merge or deploy. Clearly report any unsupported cryptographic primitives or TLS library limitations rather than simulating security guarantees.
