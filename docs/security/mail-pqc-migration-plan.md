# Mail post-quantum encryption migration plan

Original design: 2026-10-18. Implementation now exists on the mail PQ branch;
see [the implemented protocol and release status](mail-pqc-protocol.md) for exact
scope, differences and remaining gates. Production activation remains disabled.
The phases below retain the original acceptance criteria; their presence does
not assert that independent review or production rollout has completed.

## Goal and scope

Protect newly composed secure portal mail, attachments, inline media and private
subjects against ciphertext collection followed by future quantum cryptanalysis.
Provide usable recipient decryption, independently authenticated recipient keys,
device enrollment, rotation and recovery. Keep private decryption keys and content
keys off the server in plaintext.

The first release covers Basyrix secure portal mail. Ordinary incoming SMTP mail,
provider-side plaintext mailboxes, existing S/MIME/OpenPGP messages and provider
labels do not become PQ-protected through this change. Routing addresses, timing,
approximate message sizes and delivery metadata remain visible. Public TLS
authentication and browser code delivery remain separate classical trust boundaries.

## Confirmed starting point

- `app/mail.html` creates a random AES-256-GCM content key, encrypts the message
  JSON and wraps that key using RSA-OAEP or a generated 256-bit passcode.
- `services/mail-api/src/encryption.ts` accepts version-1 envelopes. ECDH-P256
  appears in the registry, but the composer implements only RSA public-key wrapping.
- `app/secure.html` decrypts passcode slots. For public-key slots it displays a
  notice directing users to another client; it does not implement decryption.
- `/drafts/:id/media` stores uploaded file bytes directly in R2. The browser seals
  attachment metadata at send time, not those file bytes. Existing server-readable
  attachment objects are outside the claimed browser encryption boundary.
- Draft subjects remain server-readable and appear in portal notification emails.
- The key registration route validates a label/string rather than demonstrating
  address ownership, validating the full cryptographic key and proving possession.
  Its authorization and replacement rules need a dedicated review.

## Cryptographic profile to freeze before implementation

| Function | Proposed choice | Requirement |
| --- | --- | --- |
| Message and attachment confidentiality | AES-256-GCM | Fresh content keys; 96-bit nonces unique per key; full 128-bit tags; authenticated metadata |
| PQ recipient key establishment | ML-KEM-1024, FIPS 203, category 5 | Native or reviewed implementation; independent vectors and interoperability |
| Content-key wrapping | Reviewed KEM–DEM construction using an approved KDF and AES-256-GCM | Bind suite, envelope version, message/recipient/key IDs and KEM ciphertext; freeze exact encodings and domain separation |
| Sender and key-transition signatures | ML-DSA-87, FIPS 204, category 5 | Separate mail signing keys; trusted key binding and canonical signed data |
| External-recipient shared secret | Existing generated 256-bit random secret | Separate delivery channel; explicit shared-secret profile; never silently choose a weak password |
| Recovery | Client-encrypted key backup under an independent generated 256-bit recovery secret | No administrator or password-reset decryption bypass |

ML-KEM establishes a shared secret; it does not directly encrypt message content
or authenticate the sender. ML-DSA supplies signatures, not confidentiality.
AES-256 is retained. FIPS 205/SLH-DSA is not needed to encrypt mail and is not a
drop-in stronger cipher.

Select a maintained, independently reviewed protocol/library before specifying
the KEM–DEM encoding. Prefer a documented hybrid classical+ML-KEM profile when
one meets the chosen security level, browser support and interoperability needs;
never invent a secret combiner. If the available hybrid profile differs from the
category-5 target, document the tradeoff instead of assigning it a category-5
label. Do not label an experimental PQ HPKE suite as a finalized standard.

Do not assume browser Web Crypto supports ML-KEM because Workers does. Measure
actual supported desktop/mobile browsers first. An audited, locally bundled
WASM implementation is a candidate, subject to randomness, side-channel,
supply-chain, CSP, memory and mobile performance review. An unsupported browser
must block the selected PQ-key profile or let the sender explicitly select the
256-bit shared-secret profile. It must never fall back to RSA/ECDH automatically.

For new shared-secret envelopes, select and review a domain-separated KDF for
uniform random secret bytes; preserve version-1 PBKDF2 decoding unchanged. A
human password needs a separate password-KDF design and must not be represented
as equivalent to a generated 256-bit secret. No compliance claim follows merely
from selecting these algorithms: FIPS 140-3 validation requires deployment-specific
module and operating-mode evidence.

## Phase 1: close plaintext gaps and define version 2

1. Create the encryption context when a secure draft is created, before any
   network upload. Encrypt subject, body, filenames, MIME information, attachment
   bytes and inline media in the client. Use generic external notification subjects.
2. Store only opaque encrypted blobs and required delivery metadata. Encrypt
   attachments in bounded chunks using a reviewed framing and nonce scheme.
   Authenticate object identity, chunk index, lengths, order and completion to
   reject substitution, reordering and truncation. Avoid loading whole videos
   into memory. Never reuse nonce/key pairs after resume, retry or draft edits.
3. Define a version-2 envelope and exact suite IDs, encoding, ciphertext/key sizes,
   parameter limits, AAD, canonical signed representation and failure behavior.
   Sign the content/attachment manifest and recipient-specific wrapping context.
   Keep BCC identities and other recipients' slots out of recipient disclosures.
4. Make draft persistence, autosave, send, preview, notifications, retry queues,
   logs, exports, media URLs and provider adapters respect the same boundary.
   Remove remote tracking content and render decrypted HTML in a restricted
   environment. Never turn server-side preview generation into a decryption path.
5. Account for sender access: the sender is an explicit authorized key slot, not
   an invisible server-held copy. Every slot can unlock the content key: a
   single classical or weak recovery slot defeats an envelope-wide PQ claim.

Acceptance: synthetic secret markers never appear in API requests, D1 rows,
R2 objects, notifications or logs outside an encrypted field. Multipart/chunk
tampering and nonce reuse tests fail safely. Unavoidable metadata is documented.

## Phase 2: recipient identities, vault and recovery

1. Generate recipient ML-KEM keys and independent ML-DSA identity/signing keys on
   enrolled devices. Never reuse production auth-api signing material for mail.
2. Implement an unlocked client key vault and actual browser decryption UI.
   Encrypt persisted private keys and backups; avoid plaintext localStorage.
   Browser non-extractability and JS/WASM memory cannot be assumed equivalent
   to hardware protection. Define lock/idle, XSS and compromised-device limits.
3. Authenticate address ownership and key registration; prove possession and
   validate key types and exact encodings. Enforce tenant/role scope, step-up
   authentication, key history and auditable replacement authorization.
4. Pin known recipient identities and show/block unexpected changes. Verify
   first contact through an independent authenticated fingerprint/QR channel;
   plan append-only key transparency with independent consistency verification.
   A key directory signed only by the same potentially compromised server is
   not sufficient protection against malicious key substitution.
5. Enroll an additional device from an existing trusted device or the independent
   recovery secret. Test recovery before enrollment completes. Account password
   reset must not grant access to old ciphertext. No administrator escrow by default.
6. Use reviewed PQ-protected device enrollment and backup wrapping, including
   their authentication. Do not reintroduce RSA-only wrapping in a convenience path.
7. Retain retired decryption keys as encrypted archives for old mail; revoke a
   compromised key for new sends and warn about affected historical ciphertext.
   Static mailbox keys do not supply forward secrecy after private-key compromise;
   any prekey/ratchet system is a separately reviewed follow-on protocol.

Acceptance: registered recipients can decrypt in each supported browser; a
server-side key swap, unauthorized registration, stale/revoked key, corrupted
backup and account-reset-only recovery cannot bypass the trust policy. Device
loss, recovery and rotation restore expected access without exposing server keys.

## Phase 3: PQ encryption and message authentication

1. For each authorized recipient/device, encapsulate to its verified ML-KEM key,
   derive a distinct wrapping key with the selected reviewed construction, and
   encrypt the content key. Bind recipient and key identity to the slot.
2. Sign the final canonical message context with the sender's separate ML-DSA
   identity. Verify against authenticated key history, not just a key supplied
   inside the envelope. Define key epochs and policy for revoked sender keys.
3. Give external recipients the explicit 256-bit shared-secret flow when they
   have no enrolled PQ key. Warn about the required independent delivery channel.
   Label unsigned first-contact mail accurately; do not claim authenticated sender
   identity simply because an AEAD tag or bearer link verifies.
4. Reject downgrade, algorithm confusion, malformed keys/ciphertexts, unknown
   suites, duplicate conflicting fields and invalid signatures. Enforce practical
   size/work limits. Never return a partial plaintext before authentication passes.

Acceptance: pinned NIST ML-KEM/ML-DSA vectors and independent implementation
interoperability pass. Wrong recipient, swapped slot, changed suite/version,
modified manifest/attachment, truncation and invalid signatures fail. Tests cover
multi-recipient and sender recovery access without exposing BCC lists.

## Phase 4: legacy migration

1. Inventory version-1 messages, wrapping types, attachments and plaintext
   subject/object copies. Read old formats; write only the new strict format
   after cutover. Show protection status per message rather than a global badge.
2. An authorized client holding the old decryption material can decrypt and
   re-encrypt old messages and attachments with fresh content keys and new slots.
   The server cannot migrate ciphertext it cannot decrypt. Messages with missing
   keys remain readable only if their original recovery material is available.
3. Do not treat rewrapping the same content key as erasing historical risk: an
   adversary may retain an old RSA wrapper. Previously copied ciphertext and
   plaintext cannot be made retroactively PQ-secure.
4. Track atomic migration and rollback state. Remove old online plaintext objects,
   wrappers and previews after verification, and document backup retention and
   provider deletion limitations. Keep the minimum legacy readers needed.

Acceptance: legacy samples remain readable; authorized migration succeeds without
server plaintext; interrupted migrations are resumable; old exposure remains
explicit in the evidence report.

## Phase 5: release and proof

1. Run capability/latency/memory tests on supported Android, iOS and desktop
   browsers. Choose the browser cryptography package and freeze the wire profile
   before estimating implementation dates. Add browser supply-chain controls and
   a separately reviewed signed native client if independent PQ code authenticity
   is required. Website-delivered verification code alone cannot defeat an active
   attacker who can replace that website code.
2. Obtain an independent cryptographic design review before production use of the
   new protocol. Review the library/module validation evidence separately.
3. Deploy compatible version-1/version-2 readers and additive storage first, then
   canary version-2 writes with disposable accounts and recipients. Exercise real
   notifications, large encrypted files, external secrets, recovery and revocation.
4. Release strict PQ-key writes progressively after canary acceptance. Monitor
   non-secret suite/version counts, failures and resource limits. On rollback,
   pause new sends if necessary; preserve version-2 readers and never silently
   resume classical wrapping under the PQ profile.
5. Publish public-only evidence: source/deployment IDs, suites, tested browsers,
   exact vector/interoperability results, ciphertext-only storage checks, recovery
   results and known boundaries. Never publish keys, passcodes or plaintext samples
   from real users.

Completion means the new portal profile has verified PQ confidentiality and
authenticated recipient/sender keys within its documented trust model. It does
not establish PQ SMTP, full provider security, protection against compromised
endpoints, public TLS PQ authentication, or whole-system FIPS certification.

## Proposed work packages

1. Plaintext leak closure, encrypted attachment framing and version-2 specification.
2. Browser capability spike, reviewed cryptography dependency and interoperability.
3. Recipient key ownership, vault, reader, device enrollment and recovery.
4. ML-KEM wrapping, ML-DSA signatures and strict downgrade policy.
5. Legacy migration, independent review, canary and production evidence.

Default choices: portal-first; category-5 PQ algorithms where supported; no
silent classical fallback; explicit 256-bit external shared secrets; user-held
recovery; no administrative decryption escrow. Recovery expectations and a final
interoperable profile must be settled before implementation, not during rollout.
