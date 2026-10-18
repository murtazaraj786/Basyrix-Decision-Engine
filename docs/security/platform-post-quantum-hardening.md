# Platform post-quantum hardening: audit and implementation plan

Status: native ML-DSA-87 application profile deployed and live-verified after the owner explicitly requested production rollout on 2026-10-18; see [the applicable FIPS review](fips-readiness.md); **Basyrix is not certified or verified quantum-safe**. Do not deploy or merge without tests.

## Verified code observations
- `services/shared/auth/crypto.ts`: password PBKDF2-HMAC-SHA256; symmetric HS256 JWTs; SHA-256 API-key hashing; TOTP HMAC-SHA1. These are not directly broken by Shor, but password strength, signing-secret entropy, and implementation validation still matter.
- The user requested removal of Cloudflare Access. Its login route, configuration and RSA verifier are removed from this feature branch; production retirement must be verified separately.
- `docs/auth.md` documents Cloudflare-managed TLS/key exchange, JWT key material, and prior password-hashing compatibility incidents. Treat documentation as assertions to validate against live configuration.
- Public edge TLS and origin certificate configuration have partial read-only evidence in `cloudflare-pqc-observations.md`. Worker-to-external API TLS, complete third-party OAuth/JWT/signing coverage, backups and stored secrets remain unverified.

## Required implementation order
1. Inventory all cryptographic operations and trust boundaries (TLS edge, origins, worker fetch, Access, OAuth, JWT, API keys, data at rest, backup, webhook signing, CI artifact signing, DNSSEC).
2. Check Cloudflare's currently supported hybrid PQC TLS capabilities and actual deployed zone/hostname configuration. Never claim end-to-end PQC from edge-only protection.
3. Add passive diagnostics and a report with algorithm, dependency, owner, provider control, HNDL exposure, risk, and migration status. No secret material in logs.
4. Add compatibility tests for login, MFA, JWT verification, API keys, OAuth, integrations, edge/origin transport and rollback.
5. Propose controlled provider configuration changes to enable hybrid PQC where supported; do not change production settings without verified access and explicit rollout approval.
6. For self-controlled connections, use supported TLS 1.3 hybrid X25519MLKEM768 with authenticated identities; do not implement custom crypto.
7. Introduce explicit exception policies for classical TLS. Never downgrade on handshake failure/timeouts. Fail closed for PQC-required paths.
8. Remove the legacy Cloudflare Access authentication path as explicitly requested. Use the existing custom-auth paths; add no replacement break-glass system. Track other provider signature dependencies separately.
9. Add CI crypto inventory checks and a migration status dashboard. Test canary, observability, rollback and downgrade attacks.

## Acceptance gates
- Initial branch-only restriction was superseded by the owner’s explicit production rollout instruction; retain explicit authorization for future production changes.
- No disruption to existing authentication and API integrations.
- Evidence-backed TLS and certificate inventory, including external provider dependencies.
- Tests passing and documented risk acceptance for classical dependencies.
- Review implementation/test evidence and obtain the owner’s rollout instruction before production promotion.

## Original Codex execution brief (superseded for the authorized production rollout)
Implement the audit, inventory, tests and safe configuration changes on this branch. Inspect repo conventions and existing CI first. Do not make blanket 'quantum safe' claims or implement primitives from scratch. Open a draft PR, do not merge.

## Implemented on the feature branch

- `scripts/crypto-inventory.mjs`: offline metadata-only scan of Git-tracked source,
  including browser code, Workers, native code, CI and platform bindings. It never
  connects to production and emits no source lines, URL literals or secret values.
- `crypto-boundaries.json`: owner, algorithm/dependency, provider control,
  harvest-now-decrypt-later exposure, migration state and next evidence for 14 boundaries.
- `crypto-baseline.json`: fingerprints of reviewed heuristic matches. CI fails for
  additions, removals and changed matching lines. Passing means source matches the
  reviewed baseline, not that deployment is secure or PQC is enabled.
- `security-reports/crypto-inventory.{json,html}`: local migration status dashboard and
  inspectable source references; CI uploads both as review artifacts. No public route.
- New API keys contain 256 random bits instead of 192. Existing keys keep the same
  prefix, lookup hashing, authorization and revocation behavior. No forced rotation.
- HS256 session/MFA verification pins algorithm and token type, rejects unsupported
  critical headers, null claims and nonfinite expiration, and expires at `exp <= now`.
  Session role elements must be strings. Current token formats remain compatible.
- The legacy Cloudflare Access route and verifier are removed per the updated user instruction.
  Native ML-DSA-87 token signing and a native ML-KEM capability probe are now added; no custom primitive implementation, TLS wrapper or automatic fallback is introduced.

### Review and reproduce

From the repository root:

```sh
node --test scripts/test/crypto-inventory.test.mjs
node scripts/crypto-inventory.mjs --check
# Open security-reports/crypto-inventory.html locally.
# After reviewing actual cryptographic source changes and updating the boundary record:
node scripts/crypto-inventory.mjs --update-baseline
```

Use the Node/npm versions in `.nvmrc` and package manifests. In `services/auth-api`,
run `npm ci --ignore-scripts`, `npm run typecheck`, and `npm test`. Compatibility tests
cover legacy passwords, session/MFA formats, retired issuer-route rejection,
API-key authentication/revocation, key rotation rejection, and malformed tokens.
Mail and cloud integration suites exercise application contracts with fixtures; they
cannot prove live TLS negotiation or provider readiness.

The scanner is deliberately heuristic, includes comments/examples, excludes tests
and vendored code, and is not a full dependency or AST audit. Changes to unmatched
lines, dynamic algorithms, aliases, unsupported languages and dependency internals
can escape detection. Keep the dependency audit and human review. Baseline refreshes
must be reviewed with the source diff; never refresh automatically in CI.

### Provider evidence and production gates

Cloudflare documentation checked on 2026-10-18:
<https://developers.cloudflare.com/ssl/post-quantum-cryptography/> describes TLS 1.3
hybrid X25519MLKEM768 and separates visitor, internal and origin connections. It also
discusses origin authentication support separately from key agreement. This is
capability evidence only. Documentation alone does not establish deployed zone, hostname, negotiation,
certificate, DNSSEC, signing or backup configuration. Subsequent read-only live
observations are recorded in `cloudflare-pqc-observations.md`.

Before any production canary, record hostname/path class, traffic owner, sensitivity
and retention, provider, current configuration, observation timestamp, TLS version,
negotiated group, authenticated identity, certificate verification, and evidence
provenance separately for every hop. Do not include credentials, tokens, plaintext,
private keys or full payloads. Obtain storage/key-wrapping and backup attestations and
verify restore access. Inventory API destinations, service bindings and origins with
their owners; source matches are candidates, not a complete deployed destination list.

For a PQC-required path, unknown negotiation is a failed acceptance gate. Where the
runtime cannot supply trusted negotiated-group telemetry, require provider evidence
or a supported authenticated transport before enabling enforcement. An HTTP header
claiming PQC is not proof. No retry to classical TLS after handshake failure, timeout,
certificate error or missing evidence. Any explicitly permitted classical path needs
owner, scope, business reason, expiry, approval and review date; no implicit exception.

Stage configuration only after verified access and explicit production rollout approval:
canary first, check login/MFA/API keys, mail envelopes, cloud OAuth/request signing,
external integrations and TLS at each hop; monitor failures and negotiation evidence.
Exercise wrong certificate, unsupported group, timeout and downgrade attempts in the
canary. Require security review before promotion. These live tests remain outstanding.

### Rollback

Application rollback: revert this branch's credential-validation/generator changes and
redeploy through the normal reviewed workflow. The MFA replay protection adds one nullable user counter column. Existing
password formats remain compatible, and the added column can remain on rollback. Both generators' API keys retain the same opaque `bxk_` contract and
SHA-256 lookup, so old and new keys work with either version. Already-expired or invalid
tokens should remain rejected. Reverting strict validation reopens the corresponding
validation weaknesses and needs security review.

Production transport rollback is a separate approved configuration change. Restore the
recorded prior configuration on explicitly classical-compatible paths only. Pause or
fail closed on PQC-required paths until compliant transport recovers; rollback must not
silently weaken their policy. Never rotate a signing or storage master secret as a
rollback shortcut: it can invalidate sessions or make stored credentials unreadable.

## Cloudflare FIPS 204 verification

`scripts/cloudflare-pqc.mjs` performs read-only API inspection using the existing
Cloudflare repository secret inside the manually dispatched Repository security
workflow (`cloudflare_pqc_audit=true`). It inspects zone settings, AOP configuration,
public AOP/COTS certificate key algorithms, Workers routes/custom domains and DNS
record names/types. Private keys and DNS record contents are never retrieved for
reporting or written to the artifact. Missing permissions remain unknown.

FIPS 204 specifies ML-DSA signatures; FIPS 203 specifies ML-KEM key encapsulation.
Neither an AES cipher suite nor TLS 1.3 alone proves either is in use. An ML-DSA
public key does not prove an active connection uses it, rejects classical peers,
or runs in a FIPS-validated module.

Current Cloudflare guidance checked on 2026-10-18:
- <https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/>
  supports ML-DSA in AOP and COTS, with OpenSSL 3.5+ origins and seed-only ML-DSA
  private key encoding on certificate upload. Uploading COTS changes the zone's
  trusted CAs and can disrupt every incompatible origin. Do not upload before
  inventorying origins and testing a canary.
- <https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/>
  describes automatic origin key exchange and compliance selections. The legacy
  Origin Post-Quantum Encryption API is now a **no-op**, so calling that API is
  not an implementation or verification of PQC.
- Workers custom domains do not have a customer-operated origin TLS endpoint;
  customer AOP/COTS keys do not apply to that hop. Confirm routing before creating
  or rotating any keys. Visitor-edge key agreement and certificate signatures
  still need independent observations.

This workspace's HTTPS proxy substitutes an OpenAI-issued leaf certificate. Its
handshake results describe the proxy, not the Cloudflare edge. Never use these
local certificate algorithms or the proxy's rejected ML-KEM handshake as proof
of Basyrix's live posture. Use the Cloudflare API and an unintercepted canary.

### Observed live result

The unintercepted GitHub runner verified hybrid TLS 1.3 X25519MLKEM768 on all 14
public hostnames. The presented public certificates use EC keys and ECDSA-SHA256
signatures, not FIPS 204 ML-DSA. After the SSL permission update, AOP inspection succeeded: disabled, no zone or
per-hostname certificates. COTS returns HTTP 401/code 1450 referencing Advanced Certificate Manager;
feature entitlement versus access restriction is unresolved, and its certificates
remain unverified.
See [the dated observations](cloudflare-pqc-observations.md) for evidence and
origin rollout prerequisites. No production settings or keys were changed.
