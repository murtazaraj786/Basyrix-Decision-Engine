# Custom authentication review and issuer-login retirement

The user explicitly requested full removal of Cloudflare Access authentication and
no replacement break-glass login. All implementation changes below are in
production following the owner-authorized rollout recorded in [FIPS readiness](fips-readiness.md). The legacy signing/storage secret was preserved. Only disposable verification accounts were created and deleted; no existing user was reset or modified.

## Removed from the application

- `/auth/access-login`, issuer configuration fields, RSA/JWKS verifier and exports.
- Admin alternate-login UI link, issuer-specific account flags and MFA exception.
- Active setup documentation and a future-engine recommendation to reintroduce it.

A header asserting edge identity never creates an app session. The retired route
returns 404 in regression tests. The remaining methods are password plus required
MFA, revocable ML-DSA-87-signed sessions, and scoped API keys. Existing passwordless
accounts can set a password using the normal single-use email reset flow; password
setup then requires MFA enrollment. Existing legacy sentinel strings are only
historical data recognized as lacking a password, not an authentication path.

## Verified issues and fixes

| Issue | Fix | Evidence |
|---|---|---|
| MFA disable allowed unlimited password guesses from a session | Use the shared per-user reauthentication attempt budget | Wrong-password lockout regression |
| Correct password reset the MFA guessing budget before MFA success | Clear only after complete authentication | Repeated correct-password / failed-MFA regression |
| Parallel failures could overwrite each other's attempt counts | Atomic D1/SQLite upsert with RETURNING | Concurrent increments tested on actual SQLite |
| MFA challenge survived a password hash change | Bind new challenges to credential fingerprint; reject missing/stale binding at route | Password-change invalidation regression |
| Persisted session was not bound to JWT user and tenant | Check persisted and current identities together | Mismatched user/tenant rejection regressions |
| Malformed persisted expiry was accepted | Reject nonfinite date parsing | Expiry regression |
| Malformed cookie threw and empty cookie became guest | Treat both as invalid presented credentials | 401 regressions |
| Concurrent recovery-code redemption could succeed twice | Conditional UPDATE and affected-row check | Forced concurrent read snapshots; only one redemption succeeds |
| Authenticator time step could be reused | Atomic per-user counter bound to the current seed | Cross-challenge replay and SQLite concurrent/stale-seed tests |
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

The [live evidence](cloudflare-auth-evidence.json), collected on 2026-10-18 at
20:50 UTC in [workflow run 39165098332](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/39165098332),
shows all eight auth consumers have signing-secret and auth-database bindings,
no retired issuer bindings, and no debug reset-token flag. The complete Access
application inventory found no matching legacy application. There is no matching
edge resource to delete. The refreshed deployed source has no legacy login marker. Live public verification confirms a 404 and no alternate-login link. The audit is read-only; the separate owner-authorized release activated the strict ML-DSA profile.

## Post-quantum limits and further review

The strict production profile signs with ML-DSA-87. The old shared
`JWT_SIGNING_SECRET` remains for encrypted-storage compatibility and is not a
session fallback. Do not inspect historical key-generation logs or rotate a
storage dependency without verifying rewrap/restore. The new issuer key was
generated with native ML-DSA and installed only on auth-api; no deployed private
key was retrieved. Independent signature verification used only the public key.

Public HTTPS certificate authentication is still ECDSA; verified hybrid key
exchange is not a complete post-quantum authentication claim. Password entropy,
the custom legacy chained KDF, 160-bit TOTP secrets, legacy recovery-code migration,
shared signing-key trust across Workers and provider-managed
storage protection remain distinct review items. No new primitive is implemented
and no self-managed origin or substitute emergency-auth mechanism is introduced.

New recovery codes use 32 random bytes (256 bits), grouped for copying. The login
field accepts the longer codes. Existing short codes remain valid until consumed
or explicitly replaced; Settings now allows replacement using the current password
and authenticator code, including for mandatory-MFA accounts. Replacement is
transactional, invalidates the previous codes, and signs out other sessions. Its
MFA retry budget is separate and cannot be cleared by re-entering the password.
No new alternate login or emergency bypass is introduced.

TOTP redemption adds the nullable `users.mfa_last_counter` column through the
existing migration mechanism. It is monotonic for the current seed and resets
only when a new seed is installed. The same step cannot be reused for enrollment,
login, or recovery-code replacement; use the next displayed authenticator code
for a second action. The existing ±30-second verification window is preserved.
The additive column can remain on rollback, but older code would reopen replay
acceptance; do not drop account data or the column to roll back.

The native ML-DSA-87 profile and broader FIPS 203/204/205 review are documented in [FIPS readiness](fips-readiness.md). The subsequent owner-authorized production cutover completed, and the refreshed audit shows strict-profile/key bindings on all eight consumers. Live verification confirms route retirement and actual ML-DSA authentication.
