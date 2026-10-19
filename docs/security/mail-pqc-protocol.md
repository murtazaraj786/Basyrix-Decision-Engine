# PQ mail implementation and release status

Status: implemented for review and canary, **not activated in production**.
`MAIL_PQC_ENABLED` and `MAIL_PQC_STRICT` are false by default. No private mail
keys have been generated for production users. The independent protocol review
and browser side-channel review required by the migration plan are outstanding.

## Implemented scope

- Client encryption of secure draft bodies, subjects, attachment bytes, inline
  media and private file metadata. External notifications use a generic subject.
- Version-2 envelope validation, authenticated recipient slots and sender
  signatures. No RSA/ECDH fallback within version 2.
- Sender access to encrypted drafts and sent mail; browser recipient decryption;
  an explicit independent-channel 256-bit secret option for external recipients.
- Mailbox ownership checks, KEM and signing-key possession proof, fresh password
  and one-use TOTP approval, atomic enrollment, signed rotation and key suspension.
- Encrypted local key vaults, separately held recovery secrets, export/restore
  for another device, five-minute unlock lifetime and historical key retention.
- Independent fingerprint verification and persistent local trust pins. Append-only
  application key records retain signed transition payloads for public history
  export and verification from an independently trusted anchor. There is **no
  independent key-transparency witness or protection against server log forks
  between uncommunicating clients**.
- Authorized client-driven legacy migration with encrypted object staging,
  revision checks, an atomic database swap, preserved secure-link addresses and
  a retry queue for deleting old objects. Failed migrations can abort; expired
  staged objects can be cleaned without deleting active message objects.

Ordinary SMTP mail, provider mailbox storage, PGP/S/MIME and Purview labels are
outside this profile. Cross-tenant/unregistered recipients use the explicit
shared-secret path; the key directory is tenant-scoped. A restored encrypted
backup enrolls the same static identity on another device, not a separately
revocable per-device identity or a forward-secret ratchet.

## Wire profile

Suite ID:
`BX-MAIL-2-HPKE-MLKEM1024-HKDFSHA512-AES256GCM-MLDSA87`.

The pinned implementation is `@hpke/core` 1.9.0 with `@hpke/ml-kem` 0.3.0
and locked `mlkem` 2.7.0, plus `@noble/post-quantum` 0.7.1 for ML-DSA-87.
The browser bundle is built locally with pinned esbuild 0.28.2, with no CDN
imports or runtime library fetching. Exact transitive versions/integrities are
in `services/mail-api/package-lock.json`.

HPKE uses ML-KEM-1024, HKDF-SHA512 and AES-256-GCM. ML-KEM support is the
library's implementation of **draft-connolly-cfrg-hpke-mlkem**, not a claim of
a finalized PQ HPKE RFC or an independently audited application protocol. This
release does not introduce a bespoke classical/PQ hybrid combiner. New suite
IDs are required for incompatible changes to draft encodings or algorithms.

ML-KEM-1024 and ML-DSA-87 have NIST security category 5 parameter sets. They
do not make the complete composition category-5 certified or FIPS 140-3 validated.
The SHA-512 fingerprint covers canonical public identity JSON, which contains
version 1 and the base64 raw KEM (1568 bytes) and signature (2592 bytes) public keys.

For each encryption operation, a new random 32-byte content key and 12-byte
nonce encrypt canonical UTF-8 payload JSON with AES-256-GCM and a 128-bit tag.
AAD binds version, suite, message ID, sender address and sender fingerprint.
The private payload contains the true subject, HTML/text, and encrypted-file
descriptors. Message-body ciphertext is limited to 1,000,000 base64 characters;
larger content belongs in encrypted attachments. There are at most 100 delivery
recipients plus the sender, within the D1 row limit.

The ML-DSA content signature covers that context, nonce and ciphertext under
the `BX-MAIL-CONTENT-2` domain. Each recipient gets either:

1. `pq-hpke`: a 1568-byte KEM ciphertext and 48-byte HPKE-wrapped content key,
   with recipient address and key fingerprint bound in HPKE info and AAD; or
2. `secret-256`: a separately generated uniform 32-byte secret, random 32-byte
   HKDF salt and 12-byte AES-GCM nonce, with the same identity/context binding.
   This is a random-secret KDF, not a user-password KDF. Its delivery channel
   is part of the confidentiality boundary: ordinary SMS, calls or classical
   email are not independently verified PQ channels. Use a previously trusted
   protected channel or an enrolled recipient key for stronger assurance.

Each slot has an ML-DSA-87 signature under `BX-MAIL-RECIPIENT-2`, binding a
SHA-512 digest of the content context and every slot field. Secure-link responses
include only the addressed recipient's slot, so BCC lists and other slots remain
hidden. The sender has an explicit slot and does not receive a notification
unless also a delivery recipient. Every slot can unlock the message: no
classical, weak-password or administrative recovery slot is added.

Signatures establish possession of a key. Address identity is established by
mailbox ownership at registration and independent fingerprint verification in
the client; a key supplied in an envelope alone is not an authenticated identity.
Pinned historical keys remain trusted for historical signatures. Suspended keys
are rejected for new sends; signature verification alone cannot attest the
time of signing or defeat replay of an already valid old message.

## Attachment format

Each file receives an independent random 32-byte key, eight-byte nonce prefix
and random file ID. The file key, prefix, plaintext length, chunk count, true
name/type, disposition and media/content IDs live inside the encrypted payload.

Chunks contain at most 1 MiB of plaintext followed by a 16-byte GCM tag. A
nonce is the random eight-byte prefix followed by the big-endian 32-bit chunk
index. AAD binds `BX-MAIL-FILE-2`, file ID, index, total count and total plaintext
size. Empty files have one authenticated empty chunk. Maximum plaintext file
size is 25 MiB. Decryption rejects incorrect total length, missing/reordered
chunks, wrong IDs or failed tags before exposing a completed download.

R2 receives only ciphertext with generic names/types. Upload framing uses bounded
chunks, but the current browser download path materializes an encrypted Blob and
the final decrypted Blob, with memory bounded by the 25 MiB file limit rather
than constant memory. Rendered mail is sandboxed without scripts/same-origin,
and remote content and active HTML are removed. Attachment downloads are user
initiated; opening a downloaded file is a separate endpoint-security boundary.

## Enrollment, recovery and key lifecycle

An authenticated user needs write access to the sending mailbox. A five-minute
challenge encapsulates a random nonce to the proposed KEM key; the client must
decrypt it and sign the enrollment proof with the proposed ML-DSA key. A separate
60-second purpose-bound approval requires the account password and a fresh
authenticator code at auth-api. Challenge consumption, the prior-head comparison
and identity replacement are atomic. Approval cannot be reused for another
challenge/purpose, and rotation requires a signature by the previous identity.

Vaults use a generated 256-bit recovery secret, HKDF-SHA512 and AES-256-GCM
with bound address/fingerprint. Only vault ciphertext and public pins persist in
IndexedDB. Unlocking verifies both signing and KEM key consistency. Enrollment
requires a recovery round-trip before activating the identity. Keys are separate
from auth-api signing keys. Account password resets and administrators have no
decryption bypass. Lost keys plus lost recovery material mean lost old mail.

Suspension requires fresh MFA approval, retains the prior public head/history
and prevents unsigned re-enrollment from bypassing that head. It cannot undo
decryption by someone who already holds a private key or content key. Rotation
reactivates a new identity using the archived previous private signing key.
Local JavaScript strings/private-key objects are not guaranteed to be erased
by the runtime when the vault locks.

## Migration and cleanup

Only a caller with send rights to the original mailbox can migrate its legacy
portal message. Legacy passcode or RSA PKCS#8 decryption happens in the browser.
Each original attachment is downloaded, encrypted with a fresh independent key,
and uploaded to immutable staging before a fresh content key/envelope is created.
All original delivery recipients and sender access must be retained. The database
swap checks the original revision and envelope and updates metadata/object
references in one fixed-size batch. Original plaintext object deletions are queued
in the same transaction, so a failed deletion can be retried.

`POST /mail/pqc/cleanup` cleans the caller's expired staging and retries up to
50 queued deletions. `DELETE /mail/pqc/migrate/staging/:migrationId` aborts an
uncommitted migration. Neither deletes a committed migration's active objects.
An operator must schedule/repeat cleanup and verify bucket/backup retention
before asserting erasure. Existing recipient passcodes may change and must be
delivered again separately; old notification subjects cannot be withdrawn.

Migration cannot retroactively protect copied plaintext or ciphertext wrapped
with old RSA keys. Merely rewrapping an unchanged content key would not repair
that exposure, so migration re-encrypts content and attachment bytes with fresh keys.

## Verification and release gates

The repository tests the actual shared browser crypto module, rather than
reimplementing it in tests:

- Five pinned NIST ACVP ML-KEM-1024 encapsulation cases and fifteen pinned
  ML-DSA-87 signature verification cases, including negative signatures.
- Independent Node/OpenSSL KEM interoperability in both directions and signature
  verification; malformed envelopes, downgrade, slot substitution and wrong keys.
- File corruption, identity swapping, truncation/reordering and backup recovery.
- Real SQLite authorization, ownership, single-use approval, suspension/rotation,
  ciphertext-only storage, migration and public recipient-slot filtering tests.
- Browser enrollment, recovery confirmation, draft/file upload inspection, send
  and external-recipient decryption, plus legacy reader compatibility.
- Local workerd execution using the deployed compatibility date and independent
  OpenSSL checks, with no production bindings or stored private keys.

Reproduce from the repository root with Node 26.11.1:

```sh
npm ci --ignore-scripts --prefix services/mail-api
npm run typecheck --prefix services/mail-api
npm test --prefix services/mail-api
node scripts/build-mail-crypto.mjs --check
node scripts/prove-mail-pqc.mjs
npm test --prefix services/auth-api
npm exec --prefix app -- playwright test --config app/playwright.mail-pqc.config.ts
```

CI records runtime evidence as `mail-pqc-runtime-proof`; a public-only snapshot
with the exact tested commit and job is retained in
[mail-pqc-runtime-proof.json](mail-pqc-runtime-proof.json). This snapshot covers
the runtime job, not the outcome of every job in that run. Current full CI and
browser results are linked from [PR 67](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/67).
Browser matrix mobile
projects are emulation, not physical-device attestation. Tests and an npm audit
without known advisories are not an independent protocol or implementation audit.

Before activation, obtain independent review of the envelope composition,
browser dependency and side-channel posture, recipient trust/recovery flows,
authorization and migration. The selected noble-post-quantum release explicitly
states it has not been independently audited and makes no constant-time claim.
Switching to an appropriately reviewed native/WASM implementation may be a
review outcome. Browser TLS/code delivery still has the public classical
authentication boundary described in the FIPS readiness report.

After review: deploy compatible readers/backend with flags off; use disposable
accounts in an isolated canary with `MAIL_PQC_ENABLED=true`; verify actual provider
notifications, real supported browsers, backup restore, R2/D1 ciphertext-only
storage and cleanup; then enable `MAIL_PQC_STRICT=true` during coordinated rollout.
Preserve version-2 readers on rollback and pause new writes instead of silently
falling back to RSA. No production deployment or activation is claimed by this document.
