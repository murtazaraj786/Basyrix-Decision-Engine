# Family adult pilot: disposable staging only

The handler defaults to 404 and has no enabled deployment configuration.
Staging must deliberately set FAMILY_PILOT_MODE=disposable-staging and
FAMILY_PILOT_ORIGIN to https://shield-family-pilot-staging.basyrix.com
(or https://shield-family-pilot.test for disposable routing tests) and use
that exact request origin. Do not point staging at any production DB.

Use one disposable AUTH_DB for normal staging login and all pilot Family
rows; seed only synthetic Family fixtures and initialize LEASE_SCHEMA there.
Create the staging-only marker manually in that disposable database:
`CREATE TABLE family_pilot_disposable_marker (mode TEXT PRIMARY KEY);`
`INSERT INTO family_pilot_disposable_marker VALUES ('disposable-staging');`
The route fails closed without the marker, and no normal migration creates it.

Use normal personal Cookie: session=... with isolated staging login. Never
import production credentials. Mutations require exact same Origin and
Sec-Fetch-Site same-origin when the browser sends that header; no cross-origin
CORS allowance. API keys, enrollment and guest cannot opt in.

Routes under /spyshield/family/pilot/circles/:circleId/leases:
- POST with adultSelfAttested=true, consent=true, and durationSeconds 1–300
  opens the caller's own lease. Returns leaseId and expiresAtMs. Reopening for
  the same circle member retires and clears the previous lease.
- PUT /:leaseId/fix accepts lat, lon, accuracyMeters (0–10000), and capturedAtMs
  (less than 60 seconds old, not future or older than the stored sample).
- GET /:leaseId/fix returns the latest fresh coordinates, accuracy and times
  only to a current member of that same circle. No invite links.
- GET on the sibling /fixes route returns a snapshot of the same circle, with
  opaque circle memberId and displayName but no lease or account identifiers.
- DELETE /:leaseId stops this session's lease and atomically clears the fix.
  A stop while offline cannot be delivered; stop local collection immediately,
  and a withheld network stop cannot extend the existing server lease. Fixes
  become invisible in at most 60 seconds, and the lease expires unconditionally.

The shared auth verifier exposes the already-verified, stored session row ID
only via an internal callback after active-account checks. It is not returned
in AuthContext or client responses. Atomic SQL statements also require live,
unexpired and unrevoked stored sessions for senders/viewers. Login revocation
therefore hides fixes as soon as the revocation commits, including an upload
that passed request authentication but had not reached its write. Revocation,
expiry, deleted membership and deleted/disabled accounts are purged on the
next authenticated pilot request. A quiet idle DB needs an explicit staging
purge schedule and disposal; none is installed here. Legacy shares and SOS
do not use these tables and are unchanged.

Verified TypeScript and SQLite-backed synthetic tests. Actual Worker/D1
runtime, isolated login routing and device acceptance still need staging
validation. No staging or production service was deployed.
