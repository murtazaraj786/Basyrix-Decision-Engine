# Custom authentication review and issuer-login retirement

The user explicitly requested full removal of Cloudflare Access authentication and
no replacement break-glass login. All implementation changes below are on the
feature branch until a reviewed deployment is made; no production signing secret
rotation, account changes or password resets have been performed by this review.

## Removed from the application

- `/auth/access-login`, issuer configuration fields, RSA/JWKS verifier and exports.
- Admin alternate-login UI link, issuer-specific account flags and MFA exception.
- Active setup documentation and a future-engine recommendation to reintroduce it.

A header asserting edge identity never creates an app session. The retired route
returns 404 in regression tests. The remaining methods are password plus required
MFA, revocable HMAC-SHA256 sessions, and scoped API keys. Existing passwordless
accounts can set a password using the normal single-use email reset flow; password
setup then requires MFA enrollment. Existing legacy sentinel strings are only
historical data recognized as lacking a password, not an authentication path.

## Verified issues and fixes

| Issue | Fix | Evidence |
|---|---|---|
| Correct password reset the MFA guessing budget before MFA success | Clear only after complete authentication | Repeated correct-password / failed-MFA regression |
| Parallel failures could overwrite each other's attempt counts | Atomic D1/SQLite upsert with RETURNING | Concurrent increments tested on actual SQLite |
| MFA challenge survived a password hash change | Bind new challenges to credential fingerprint; reject missing/stale binding at route | Password-change invalidation regression |
| Persisted session was not bound to JWT user and tenant | Check persisted and current identities together | Mismatched user/tenant rejection regressions |
| Malformed persisted expiry was accepted | Reject nonfinite date parsing | Expiry regression |
| Malformed cookie threw and empty cookie became guest | Treat both as invalid presented credentials | 401 regressions |
| Concurrent recovery-code redemption could succeed twice | Conditional UPDATE and affected-row check | Forced concurrent read snapshots; only one redemption succeeds |
| Newly generated signing secret was not explicitly masked in Actions | Register masking before writing step output | Workflow source review; rotation workflow was not run |

The tests reproduced the MFA reset/stale challenge and identity/expiry/cookie
issues before fixes. A forced snapshot race reproduced two successful recovery
redemptions before the conditional-update fix. The locking SQL is exercised by a
real SQLite-backed test adapter rather than only a SQL-pattern fake.

## Deployment and Cloudflare retirement

The read-only `cloudflare-auth-audit.mjs` inspects deployed Worker binding presence,
source markers and exact legacy Access app/policy metadata. It does not read D1
user rows or retrieve/log signing secrets, passwords, MFA seeds or login tokens.
No original secret-generation logs are fetched. Binding presence cannot prove
entropy, equal values across Workers, or that the reviewed branch is deployed.

Before withdrawing a legacy edge application, confirm a working custom-auth admin
account and deploy the reviewed route/verifier removal. Remove the two retired
issuer variables through normal Worker configuration deployment. Remove only the
exact legacy login application after matching its domain/path and configured
application identity; broad or unrelated Access applications require explicit
scope review. Existing issuer JWTs must never remain accepted by the app after
retirement. Do not delete a broad policy as a substitute for removing the verifier.

Production cleanup status and any provider permission gaps will be recorded from
the read-only audit. The branch is a draft PR and must not be represented as a
production deployment.

## Post-quantum limits and further review

HMAC-SHA256 sessions avoid RSA/ECC at the application credential layer, provided the
shared secret was generated with adequate entropy. The supported workflow uses
32 random bytes, but deployed entropy and equality have not been attested. If
previous rotation logs exposed a generated value, coordinate a fresh rotation
across all consumers; do not inspect or reproduce that value in chat or artifacts.

Public HTTPS certificate authentication is still ECDSA; verified hybrid key
exchange is not a complete post-quantum authentication claim. Password entropy,
the custom legacy chained KDF, 160-bit TOTP secrets, legacy recovery-code migration,
TOTP time-step replay, shared signing-key trust across Workers and provider-managed
storage protection remain distinct review items. No new primitive is implemented
and no self-managed origin or substitute emergency-auth mechanism is introduced.

New recovery codes use 32 random bytes (256 bits), grouped for copying. The login
field accepts the longer codes. Existing short codes remain valid until consumed
or explicitly replaced; Settings now allows replacement using the current password
and authenticator code, including for mandatory-MFA accounts. Replacement is
transactional, invalidates the previous codes, and signs out other sessions. Its
MFA retry budget is separate and cannot be cleared by re-entering the password.
No new alternate login or emergency bypass is introduced.
