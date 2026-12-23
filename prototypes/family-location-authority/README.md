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
