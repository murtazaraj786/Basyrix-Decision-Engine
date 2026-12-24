# Disposable adult location authority experiment

**Nothing here is mounted in a Worker or included in an app.** No coordinates other than
arbitrary synthetic fixtures are used. Run `node --test prototypes/family-location-authority/authority.test.mjs`
with Node's built-in SQLite. This extends the earlier revocable-location staging design by
testing a race the earlier dynamic audience SQL did not cover: an invited adult joins or leaves
after the sender has reviewed consent. A membership epoch trigger prevents a new member from
receiving a previous fix, and prevents an old fix from reopening even if the same membership
set is later restored.

The SQL experiment deliberately models one authoritative DB with circle memberships, active
personal login sessions and lease rows. Production currently has separate identity and
Family D1 databases. It is **not** safe to simply point these predicates at the Family database,
duplicate membership there, copy sessions, or move precise points into an unreviewed credential
store. Choose the production authority/storage migration and partitioning first, with explicit
access controls and data-at-rest/retention review. Membership updates, consent epoch changes
and login revocation must be authoritative to the same lease read/write decision. The identity
worker should own that transaction; any other workers get a narrow authenticated service
interface, not broad write access. The current Family safety API can remain independent during
this work but must not be a second authority for live location.

The experiment verifies an exact reviewed audience, active sender/viewer sessions, current
membership epoch, bounded duration of up to 300 seconds, strict finite coordinates and captured
age less than 60 seconds. The first integration stores **one explicitly requested/current fix**,
not a continuous feed. A replacement lease erases the earlier fix; recipient membership
change immediately denies reads/writes and cannot reopen the lease. Stop deletes the row,
logout and account deactivation hide it; the purge removes revoked, expired, changed-audience
and stale rows. Production must schedule erasure even when nobody opens a map, redact location
from logging/analytics, and retain no trail.

Native UI next: personal account only, load the actual authorized audience and consent epoch,
display member names, purpose, expiry and stop control. Require adult self-attestation and
explicit affirmative consent. OS permission review is separate from Start (permission grant
must never auto-start); capture a single current foreground fix only after a second explicit
Start, and send it only after an authorized lease starts. Cancel on Stop/pause, permission loss,
session loss or expiry; attempt server stop even when the app cannot confirm it, and report
the server lease deadline if offline. No background location permission or remote request.
Decide whether repeated visible foreground updates are warranted only after this one-shot
contract is reviewed and tested end-to-end.

Do not send actual location or map bounds to third-party map tiles, geocoders, fonts, analytics,
crash or replay systems; tile requests can themselves reveal a view's location. Use a restricted
first-party tile/asset service with retention and access review, or an explicitly coordinate-free
list when unavailable. No public share link or maps without active authorization. Before
release, exercise synthetic two-account tests across the real staging Worker, revoked sessions,
membership and audience changes in flight, app backgrounding, offline preview, no third-party
requests, and ordinary builds with GPS disabled. Update the precise-location privacy notice
before a deliberate, signed native release. This is a proof, not a deployable feature.

## Authenticated consent transport rehearsal

`consent-rehearsal.mjs` exercises the real shared Basyrix authentication and session-token
verifier in strict ML-DSA-87 mode. The integration test generates an ephemeral fixture issuer
key and uses only its public key for verification, creates actual opaque signed sessions
in the same synthetic SQLite DB as membership, and rejects API-key or ambiguous cookies.
It gives a review response containing the exact named audience and membership epoch, then
requires a separate conscious adult consent POST with that epoch and exact opaque audience,
a bounded lease duration, and a session that is still valid in the atomic insertion.
Stop deletes only the caller's own session lease. All responses are no-store.

This is an unmounted backend handshake. It admits only the reserved .test origin,
an explicit enable setting and the synthetic-only authority marker, with no coordinates
endpoint and GPS disabled in its responses. It is not an Android signing or device
attestation implementation and no real account or app package was used. The separate
native app must bind the review UI and stop flow to this contract only after migration
and dedicated first-party staging verification. Its build must remain GPS-free until then.

Production cutover requires a reviewed maintenance window: freeze existing Family circle
mutations and GPS writes; revoke old sharing and remove old precise fixes rather than copy
them; move authoritative circle/member and associated invite/safety state to the chosen
identity-owned authority; verify row membership and ownership integrity with no coordinate
data, and confirm there is exactly one writable authority. Route every membership operation
and account deletion through that authority before enabling consent; do not perform dual
writes or allow legacy GPS to remain reachable. Rollback is disabling the capability and
clearing new short leases, not pointing location requests back at stale consent. Any
backup/retention changes require review. Nothing in this proof performs these operations.

Test command from the repository root: `npm --prefix services/spyshield-api test -- --run test/family-authority-rehearsal.test.ts`.

## Fresh challenge and hardware-verification boundary (unmounted)

`challenge-rehearsal.mjs` is a separate reserved-origin, strict ML-DSA synthetic authority
rehearsal. Its distinct `named-recipient-synthetic-only` marker disables the earlier
non-challenge handler in the same DB and rejects fixture databases using the earlier
challenge marker. Recreate a disposable database; this is not a migration.
A review lists eligible named adults at the current membership epoch, without granting
access. `POST select` then accepts a unique subset of 1–9 eligible member IDs, that epoch, the
fixed **non-location** purpose and a 1–300,000 ms duration. In the same SQL statement,
it stores the selection and returns just those names for explicit review and a short opaque
review ID scoped to the sender's current personal session. A newer selection replaces the
previous pending review for that sender/circle without altering an already issued challenge.
`POST issue` accepts only that
ID and explicit adult self-attestation and consent; callers cannot alter the selected audience,
purpose or duration at confirmation. This issues a random 256-bit
nonce hashed into a 32-byte challenge digest (returned in hex; decode to exactly 32 raw bytes before Android attestation or proof signing) binding the authenticated session, owner,
circle, exact audience, epoch, duration, deadline and purpose. Challenges expire within
60 seconds. The DB stores the digest and exact consent context, not the raw nonce or any
attestation certificate/evidence. No client-supplied account/session identity is accepted.

Proof redemption requires a trusted server-side attestation verifier dependency. By
default there is **no verifier**, so redemption fails closed. A real implementation must
validate the full chain to reviewed Android attestation roots, verify revocation and
fresh challenge binding, an isolated test application ID and separately pinned staging
APK certificate, hardware-generated TEE or StrongBox key, verified boot and device lock,
per-operation local user authentication policy, signing purpose, and signature proof
of possession. An emulator, software Keystore key, app publisher certificate alone,
or client-asserted hardware metadata cannot satisfy this gate. The prototype's test
uses an ephemeral software key to verify the challenge signature and separately supplies
**synthetic** hardware-verifier outputs; even its accepted receipt reports
`hardwareVerified:false`, `rehearsalOnly:true`, and `gpsEnabled:false`. No real hardware
certificate parser, pinned attestation root set, or verifier is implemented here.

After verifier returns, one same-authority DB statement rechecks active signed session,
unchanged membership epoch, unrevoked/unconsumed challenge, deadline and purpose and
inserts a single short consent lease. Triggers expend the challenge and make Stop's
persistent revocation delete any lease atomically. Expenditure prevents replay;
logout/membership change invalidates a grant even if the verifier was in flight.
The independent `GET recipient-status/:receiptId` returns only an active rehearsal
boolean and disabled-capability flags; it exposes no identity, map position, timestamps
or attestation metadata. The caller needs their own active signed personal session,
current eligibility and exact selected member ID. The SQL read rechecks the verified
unused-to-spent challenge, the joined live lease, current epoch, exact selected adults,
and the original sender's active session. No role (including guardian or admin) creates
a bypass. A new active session of the same eligible named recipient may read; a revoked
session may not. Stop, expiration, replacing the lease, or changing membership or fixture
eligibility denies access. Returning to an earlier membership/eligibility state does not
reopen an older receipt. All responses are no-store and invalid receipt authorization is
404 (missing or invalid personal auth is 401). The opaque receipt ID does not grant access
on its own. There is no network delivery, coordinates, location transport/upload/read,
route mounting, or product client change.

The adult roster is synthetic-only and is not an age/guardian verification provider.
Real eligibility requires an independently reviewed production age/account policy and
storage design. A real linkage and disclosure UX must require explicit selected-name
review rather than auto-select, and must not conflate guardian or company privileges.
Before production, separately review real attestation, storage partitioning, defenses
against review issuance abuse, and automatic expiry/retention for review, challenge and
lease rows. Synthetic tests prove route/SQLite atomicity, not deployed D1, phone identity,
eligibility verification or actual sharing.

Physical test plan: use a separately named test-only Android application ID
`com.basyrix.spyshield.familytest`, separate ephemeral test signing key and disposable
accounts/authority only. No access to real accounts, no GPS permission, no production
APK signing key, no live coordinates, no public maps, and no production authority
activation. The app must show the current consent audience/purpose/expiry; only after
adult review and separate deliberate confirm may a hardware key be generated with the
server's challenge and per-use OS authentication. Validate the physical handset's
attestation chain and security level, challenge-specific signature, refusal on emulator,
cancellation/background, OS credential changes, lock/unlock, replay, expiration,
Stop, and membership/session changes in flight. Review trust roots/revocation updates,
hardware test evidence, DB migration/rollback and private first-party map/retention
before any proposal to enable real foreground location sharing.
