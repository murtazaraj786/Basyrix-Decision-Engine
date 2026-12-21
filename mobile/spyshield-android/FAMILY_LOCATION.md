# Android Family location sender: release gates

The Android app does not yet send Family location. Personal sign-in already provides
a signed-in session. Business enrollment must never authenticate Family requests.
No location or foreground-service permission is required by this design note.

The current POST /spyshield/family/location route is account-wide. It accepts a
point when any sharing circle is active, and stores one latest point per account.
The visibility route is useful for explaining existing sharing, but a separate
visibility check cannot restrict or authorize the next point for a selected circle.
DELETE /me/location revokes every circle, rather than just the current session.
Do not use those endpoints to implement selected-circle tracking without the
server-side boundaries below.

## Required before enabling

- Authenticated adult member chooses one existing circle, reviews the audience,
  and explicitly starts a finite sharing window from the visible app.
- The server opens an expiring lease for that member and circle. At write and read,
  enforce current membership, revocation, expiry, and the bound circle. Switching
  to a different circle cannot reuse either a lease or its last location. Stop
  must affect only this lease and hide its point, not other active shares.
- Native Android permissions, a visible location foreground service with ongoing
  notification and a Stop action, and no boot receivers or remote starts. Denied
  permissions, denied notification visibility, sign-out, process death, or
  expired/unauthorized leases must never result in silent collection or restart.
- No disk queue or location history. Stop capture immediately when offline;
  the server lease must expire independently and limit any residual visibility.
  Explain the offline behavior before consent. Do not claim instant remote
  revocation when the network is unavailable.

## Test before any user-device rollout

Use a disposable adult account in a non-production environment, two circles,
and simulated coordinates only. Check that a second circle cannot see the point,
expiry and removal reject uploads and hide stored coordinates, stop works from
the notification and on sign-out, and denied permissions or process restart
never resume sharing. Cover approximate location and denied notifications on
a recent Android emulator, then repeat permission/lifecycle checks on hardware.
