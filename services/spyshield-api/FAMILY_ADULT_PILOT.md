# Family adult pilot: disabled server route

This request handler is not mounted. It requires an explicit enabled=true
dependency (default off), a separate initialized lease schema, a per-request
personal-session verifier and the existing application mutation/CSRF guard.
No deploy config enables it. The tests use synthetic coordinates and a SQLite
D1-shaped fake; no live account or Cloudflare request is used.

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

The current shared AuthContext exposes a subject and session kind, but not a
stable server-derived revocable session ID. Do not use a credential, raw token
or subject in its place. Before mounting, integrate a verified server session
identity, tie logout/revocation and account deletion to lease erase, and arrange
cleanup of expired/revoked rows. Validate authorization and revocation end to
end in disposable D1 fixtures (including concurrent logout/read and expiry).
Review existing CSRF checks for any native caller before enabling. This
prototype does not add a client or change the legacy Family or SOS routes.
