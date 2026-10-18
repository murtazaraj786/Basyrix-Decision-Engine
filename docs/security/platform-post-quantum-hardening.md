# Platform post-quantum hardening: audit and implementation plan

Status: audit started; **Basyrix is not certified or verified quantum-safe**. Do not deploy or merge without tests.

## Verified code observations
- `services/shared/auth/crypto.ts`: password PBKDF2-HMAC-SHA256; symmetric HS256 JWTs; SHA-256 API-key hashing; TOTP HMAC-SHA1. These are not directly broken by Shor, but password strength, signing-secret entropy, and implementation validation still matter.
- `services/shared/auth/access.ts`: Cloudflare Access JWT verification uses RS256. Do not replace signature verification locally with a different algorithm: the issuer must support it.
- `docs/auth.md` documents Cloudflare-managed TLS/key exchange, JWT key material, and prior password-hashing compatibility incidents. Treat documentation as assertions to validate against live configuration.
- Cloudflare TLS, edge-to-origin encryption, worker-to-external API TLS, third-party OAuth/JWT, signing, backups and stored secrets are **not yet audited**.

## Required implementation order
1. Inventory all cryptographic operations and trust boundaries (TLS edge, origins, worker fetch, Access, OAuth, JWT, API keys, data at rest, backup, webhook signing, CI artifact signing, DNSSEC).
2. Check Cloudflare's currently supported hybrid PQC TLS capabilities and actual deployed zone/hostname configuration. Never claim end-to-end PQC from edge-only protection.
3. Add passive diagnostics and a report with algorithm, dependency, owner, provider control, HNDL exposure, risk, and migration status. No secret material in logs.
4. Add compatibility tests for login, MFA, JWT verification, API keys, OAuth, integrations, edge/origin transport and rollback.
5. Propose controlled provider configuration changes to enable hybrid PQC where supported; do not change production settings without verified access and explicit rollout approval.
6. For self-controlled connections, use supported TLS 1.3 hybrid X25519MLKEM768 with authenticated identities; do not implement custom crypto.
7. Introduce explicit exception policies for classical TLS. Never downgrade on handshake failure/timeouts. Fail closed for PQC-required paths.
8. Evaluate post-quantum signature migration only where signing/verifying parties support it. Preserve Cloudflare Access RS256 verification until issuer supports a standard alternative.
9. Add CI crypto inventory checks and a migration status dashboard. Test canary, observability, rollback and downgrade attacks.

## Acceptance gates
- No modifications to main or automatic deployment.
- No disruption to existing authentication and API integrations.
- Evidence-backed TLS and certificate inventory, including external provider dependencies.
- Tests passing and documented risk acceptance for classical dependencies.
- Human security review before production rollout.

## Codex execution brief
Implement the audit, inventory, tests and safe configuration changes on this branch. Inspect repo conventions and existing CI first. Do not make blanket 'quantum safe' claims or implement primitives from scratch. Open a draft PR, do not merge.
