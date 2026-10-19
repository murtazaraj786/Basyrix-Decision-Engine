# FIPS and post-quantum readiness, 2026-10-18

**No whole-system FIPS or end-to-end post-quantum compliance claim is established.**
This review covers the cryptographic FIPS standards relevant to the inventoried
platform, not unrelated federal standards. Algorithm selection, test conformance,
CAVP algorithm validation, CMVP module validation and a deployed application are
separate claims. Passing our tests is not a NIST certificate.

## Production status after owner-authorized rollout

The owner explicitly requested production deployment. PR #64 was merged as
`809f5a09cf9c4b40e0a999d2e83706ff4070ad15` on 2026-10-18 at 20:48 UTC.
All eight API Workers and all ten frontends deployed successfully. The strict
`ML-DSA-87` profile is active on all eight auth consumers; only auth-api holds
the new private key. The existing `JWT_SIGNING_SECRET` was preserved for storage
compatibility, not accepted as a session fallback in the strict profile.

[Production deployment versions and public verification key](production-mldsa-deployment.json),
[public-client auth checks](production-mldsa-verification.json), and the
[independent production signature verification](production-session-signature.json)
record the result. The exact disposable session's category-5 signature was verified
with Node/OpenSSL in [run 39165546127](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/39165546127).
Public checks passed signup, MFA enrollment/login, recovery-code login,
TOTP/recovery replay rejection, tampering rejection, logout and revocation.
The test account was deleted. Six service checks intentionally expected a
role-denial 403 with the authenticated-account message, proving verification
without granting the test account access to other product data; issuer and
Shield account checks returned 200. This is not a successful business-operation
test for every product role.

GitHub runner public requests encountered Cloudflare's edge browser-integrity
filter. Public auth checks ran from the managed workspace using the explicit
Basyrix release-client identifier and configured proxy/CA trust. Only nonsecret
session UUID/user UUID/handle digest were sent to the Actions signature job;
the Cloudflare credential stayed in Actions. No WAF/TLS protection was disabled,
no production private key retrieved, and no privileged test account was created.

## What is implemented and tested

The strict application-token profile uses native **ML-DSA-87**, NIST security
category 5, for sessions, MFA challenges and enrollment tokens. It follows the
ML-DSA JWS algorithm identifier in [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
The runtime performs the primitive; this repository does not implement lattice
arithmetic, SHAKE or a new signature scheme. The issuer holds the private key;
other Workers receive only the configured public key. Algorithm, type, key ID,
expiry, purpose and credential binding are checked. HS256 is rejected outright
when the ML-DSA profile is selected, even if a legacy secret is present.

A 4,627-byte signature cannot fit a normal browser cookie. The cookie therefore
contains a random 256-bit bearer handle and a session UUID. D1 stores the ML-DSA
signed envelope with the handle's SHA-256 digest; it does not store the bearer
value. Both the signed identity and the current session/user state are checked.
A database reader cannot use the signed envelope directly as a cookie. D1's
own encryption and the issuer's secret-storage boundary remain provider concerns.
The signature's category 5 rating does not upgrade the whole system to category 5:
256-bit bearer values have a generic 128-bit quantum search margin, and human
passwords/OTP require their separate controls.

New encrypted-mail passcodes now contain 256 uniformly random bits, replacing
roughly 48-bit generated codes. The sender's browser and the server generator
match, and the recipient accepts the full 71-character grouped code. Existing
short-code envelopes remain decryptable with their original parameters. Do not
claim old mail gained entropy or that RSA-wrapped mail became post-quantum.

## Applicable standards and actual status

| Standard | Purpose | Application evidence / status | Remaining boundary |
|---|---|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM key establishment | Native ML-KEM-1024 encapsulation/decapsulation round trip passes in workerd. Previous live probes negotiated hybrid X25519MLKEM768 on 14/14 hostnames. | The runtime probe does not change TLS. External fetch, internal hops and every client negotiation are not attested. Do not equate the round trip with algorithm validation. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA signatures | ML-DSA-87 strict application profile; 15 pinned NIST ACVP external/pure verification vectors (positive and negative); independent OpenSSL verification; auth lifecycle tests. | Production cutover completed and live signature verified; see current status above. No CAVP validation number or CMVP module attestation established. Public certificates are ECDSA. |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA stateless hash-based signatures | Assessed. Native `SLH-DSA-SHA2-256s` probe returns `NotSupportedError` in current workerd. Cloudflare's published modern-algorithm set lists ML-DSA/ML-KEM, not SLH-DSA. | No SLH-DSA implementation added. Category-5 SLH-DSA is an alternative with different assumptions/tradeoffs, not a requirement to combine with ML-DSA. A validated supported signer/verifier would be needed for that profile. |
| [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) | AES block cipher | Mail envelopes and CSPM credential storage use AES-256-GCM; new mail wrapping passcodes have sufficient generated entropy. GCM is specified separately in SP 800-38D. | Master-key entropy, nonce lifecycle, backups and provider-managed at-rest boundaries are not comprehensively attested. AES does not fix classical RSA wrapping. |
| [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | SHA-2 / SHA-1 hashes | SHA-256 lookup/fingerprints and HMAC-SHA256 remain; TOTP uses HMAC-SHA1 with atomic redemption/rate limits. SHA-1 TOTP is not a SHA-1 signature. | Legacy KDF review and entropy still matter. Digest width alone does not establish overall security or module validation. |
| [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) | SHA-3 / SHAKE | SHAKE is an internal dependency of native ML-DSA/ML-KEM. Native signature vectors test those compositions. | No separate SHAKE validation or application requirement is claimed. Do not implement SHAKE in JavaScript to gain a checkbox. |
| [FIPS 198-1](https://csrc.nist.gov/pubs/fips/198-1/final) | HMAC | Legacy sessions, webhook signatures and OTP use keyed hashes. The strict new session profile removes shared signing secrets from verifiers. | Password/secret entropy, domain separation and replay controls are separate. Check NIST's SP 800-224 transition status when making a regulated compliance assertion. |
| [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) | Classical digital signatures | RSA/ECDSA remain in public certificates, cloud-provider authentication and release/integration contracts. | These can be approved classical algorithms while remaining vulnerable to Shor. They prevent an end-to-end PQ authenticity claim. |
| [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final) | Cryptographic module validation | No matching validated module certificate, approved-mode configuration and deployed operating-environment evidence has been obtained for this Workers application. | Require provider attestation covering the exact module version, environment, approved services/algorithms and key generation. BoringSSL ancestry and successful vectors are insufficient. |

This matrix deliberately does not label every row compliant. FIPS numbers are not
security levels. FIPS 205 does not supersede FIPS 204. A current draft, future
algorithm or a product's general FIPS marketing statement is not evidence for
this deployment.

Provider capability sources checked on this date:

- [Workers Web Crypto modern algorithms](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/#modern-algorithms), behind `webcrypto_modern_algorithms`.
- [Workers crypto limitations](https://developers.cloudflare.com/workers/runtime-apis/nodejs/crypto/), including the absence of a user-selectable FIPS mode.
- [Cloudflare PQC](https://developers.cloudflare.com/ssl/post-quantum-cryptography/): visitor-edge PQ authentication remains under development; ML-DSA origin controls do not replace visitor certificates.
- [NIST CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) and [CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program): formal validation is distinct from local testing.

## Reproduce and inspect proof

Use Node 26.11.1 (including its OpenSSL ML-DSA implementation) and the auth-api locked dependencies:

```sh
npm ci --ignore-scripts --prefix services/auth-api
node --test scripts/test/generate-mldsa-keys.test.mjs
node scripts/prove-mldsa.mjs
```

The report is `security-reports/mldsa-proof-local.json`. It records algorithm,
category, exact NIST case IDs/results, source commit/input digest, workerd version,
independent Node/OpenSSL version and negative checks. No private key or production
credential is included. The NIST fixture is a selected external/pure sigVer group,
not the entire ACVP keyGen/sigGen/sigVer validation suite. Signature-generation
interoperability is separately checked by Node’s OpenSSL `node:crypto` API against workerd’s BoringSSL output. The system OpenSSL CLI may be too old on hosted runners; it is not silently treated as passing.

The manual Repository security input `mldsa_live_proof=true` runs the same bundled
application signing code in an isolated deployed Worker named for the Actions run.
It has **no production bindings**, generates ephemeral keys, exposes only a fixed
proof operation and is deleted in `finally`. It refuses to overwrite an existing
Worker. This proves the deployed runtime, not production auth activation. The
artifact `mldsa-conformance-proof` contains only metadata and test results.

## Observed deployed proof and production status

[Actions run 39163742580](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/39163742580)
passed on source commit `79560897fe3b98b6fb9c9c7318a33173881f35cf`.
The [deployed runtime evidence](mldsa-proof-live.json), observed at
2026-10-18T20:32:27.497Z, records category-5 ML-DSA-87, all 15 selected NIST cases,
strict negative checks, and independent Node/OpenSSL 3.5.9 verification.
ML-KEM-1024 round-trip passed; the SLH-DSA-SHA2-256s probe returned
`NotSupportedError`. The job completed successfully after deleting its isolated
Worker. No production bindings or authentication keys were used by the canary.
The [runner workerd evidence](mldsa-proof-local.json) is saved separately.

The same run's earlier production binding audit found
**no ML-DSA profile/public/private/key-ID bindings on any of the eight consumers at that earlier observation**.
That earlier canary was runtime evidence only. The refreshed [production binding audit](cloudflare-auth-evidence.json) and live production verification above establish subsequent activation; full-system compliance remains unproven.

## Reviewed production cutover

The initial production key was generated in Actions and installed only on the issuer, with public verification material on consumers. Existing signing/storage secrets were not rotated. The following cutover procedure was completed under the owner's explicit production instruction; it remains the reference for subsequent reviewed rollouts. The strict profile never falls back on a cryptographic error.

1. Complete security review of the profile, the additive nullable
   `sessions.signed_token` migration, legacy account migration and the existing KDF.
2. Run the offline key ceremony with `node scripts/generate-mldsa-keys.mjs --out-dir
   /private/new-directory`. The directory must not exist; mode is 0700 and files
   are 0600. Public key ID is SHA-256(SPKI). Only its fingerprint is printed.
3. Install `MLDSA_PUBLIC_KEY` and `MLDSA_KEY_ID` on all eight consumers. Install
   `MLDSA_PRIVATE_KEY` **only on auth-api** via secret stdin. Keep provisioning
   files out of source, artifacts and logs. Protect an approved encrypted backup
   before securely removing transient provisioning files.
4. Deploy reviewed code/compatibility flags while the old profile still runs.
   In staging, select `AUTH_TOKEN_PROFILE = "ML-DSA-87"`, confirm missing-key and
   unsupported-runtime failures, then verify all eight consumers with public-only
   configuration, normal MFA/recovery/reset, opaque-cookie expiry and revocation.
5. During a coordinated production maintenance window, select the same strict
   profile on every consumer and issuer. Existing HS256 sessions and MFA challenges
   stop verifying; users sign in again. Do not enable a mixed acceptance fallback.
   Confirm live key IDs, key types and successful cross-service authentication;
   binding presence alone does not prove a matching key pair.
6. Remove the old `JWT_SIGNING_SECRET` from consumers only after checking other
   uses. In particular CSPM storage can derive encryption from that secret: never
   delete or rotate it without a separately verified credential rewrap/restore plan.
   Retaining that storage key does not enable HS256 acceptance in the strict profile.

Unknown profile/missing configured keys fail closed. For any rollback from the
strict profile, pause authentication and obtain security review before explicitly
restoring a legacy deployment. Do not create an automatic downgrade. Existing
opaque cookies are intentionally invalid to older code. Leave additive columns
in place, preserve protected keys, and require users to authenticate again.

Remaining work to claim full-system PQ readiness includes public certificate
signatures, every external/internal transport hop, mail RSA/ECDH wrapping,
provider JWT/request signatures, DNSSEC/update signing, storage and backup
attestations, legacy credentials, key custody and the custom chained password KDF.

## Mail PQ migration implementation (not activated)

A version-2 portal implementation is prepared behind disabled release flags.
See [mail-pqc-protocol.md](mail-pqc-protocol.md) for the exact algorithms,
NIST/OpenSSL/workerd/browser evidence, migration and recovery flows. It closes
new-profile attachment/subject plaintext gaps, but does not retroactively protect
legacy data. Independent protocol/dependency/side-channel review and a real
provider canary are outstanding. This does not establish FIPS 140-3 validation
or change the production status above.
