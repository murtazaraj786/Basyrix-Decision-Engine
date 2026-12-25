# Family Shield

Family safety is available in the signed Android app for personal accounts. Adult circles, invites,
member visibility, pause/erase, manual location-free check-ins and SOS, activity and leave controls
use the real authenticated API. This is not an emergency monitoring service or a release of remote
member GPS. The optional [own-device map](#own-device-gps-map-preview-foreground-only)
runs independently; it does not transmit positions.

This document distinguishes current safety behavior from the legacy API contract and the reviewed
requirements for future location features. Code: `services/spyshield-api/src/family.ts`, tests:
`services/spyshield-api/test/family.test.ts`.

## Recipient consent repair (draft until release gates pass)

This proposed backend repair deliberately does not release person-to-person GPS. In both API implementations, legacy sharing enable and location writes return 409; map responses contain no fix, accuracy, battery or last-seen metadata; old location-derived events are excluded and historical/new SOS positions are not returned. Adult self-consented membership, location-free check-ins and SOS, acknowledgement, membership exit, pause and explicit subject-scoped erasure of device-derived rows remain available. Voluntary SOS/check-in notes and manually named places are preserved. The daily consumer maintenance expires location records beyond seven days and events beyond thirty days even if the circle is idle; expired derived place state is pruned.

The additive migration records a one-time marker and atomically clears prior unbound sharing flags. It preserves retained rows and existing deletion/retention behavior; membership join, leave and identity/role/name changes atomically invalidate the affected circle’s sharing flags and increment its epoch. The review-only authenticated consent endpoint returns the current membership epoch and opaque named candidate IDs, or validates an adult's self-attested selection against that snapshot; it persists no grant and cannot activate sharing. Self-attestation is not verified age, identity, or authority. Historical manually defined places and user-written safety notes remain distinct from device-derived coordinates and need their own privacy/retention review before any future GPS rollout.

Do not merge/release a migration without staged D1 rehearsal and a maintenance freeze preventing old and new Workers from serving concurrently. Never roll back to a Worker that accepts unbound legacy sharing. New GPS requires independently verified adult identity and recipient-specific authority, a revocable session/device-bound grant, authorized first-party mapping, retention/deletion review including older SOS position attachments, and physical and abuse-safety validation. Guardian/dependant workflows remain separate and are not enabled. No remote start.

## Why the rules are strict

Shield exists to find stalkerware. A feature that shares a phone's location, or acts on a phone remotely,
is the same capability a stalker or a coercive partner wants. So the design assumes the worst person is
using it and requires independently tested, fail-closed authority before any person-to-person location feature can be released.

## Existing API contract (including legacy GPS routes)

All routes are under `/spyshield/family`, require a signed-in **session** (API keys get 401), and are
available to approved accounts with the Shield surface. Check `GET /location-capability` first;
it currently returns `{ enabled: false, safetyVersion: 1 }`. The proposed repair refuses legacy sharing activation and position writes and redacts device-derived location data. The compatibility routes below must not be treated as a supported release or called by new clients.
Native safety uses the location-free view and explicit SOS without position.

| Area | Routes |
|---|---|
| Circles | `POST /circles`, `GET /circles` |
| Consent | `POST /circles/:id/invites` (guardian), `POST /invites/accept` (needs `consent: true`) |
| Sharing | `POST /circles/:id/me/sharing`, `POST /circles/:id/me/protection-sharing`, `GET /me/visibility`, `DELETE /me/location` |
| Location (legacy, not released for native clients) | `POST /location`, `GET /circles/:id/map` |
| Places | `POST/DELETE /circles/:id/places` (guardian) |
| Safety | `POST /circles/:id/sos`, `POST /circles/:id/checkin`, `GET /circles/:id/events`, `POST /circles/:id/events/:eid/ack` |
| Leaving | `DELETE /circles/:id/me`, `DELETE /circles/:id/members/:memberId` (guardian) |

## Historical contract rules (not production GPS assurance)

The location-sharing, last-seen and SOS attachment behaviors described below are historical, not allowed by the proposed backend repair.

1. **Sessions only.** No API key reaches location data.
2. **Joining takes the invitee's own consent.** Their own session, a single-use code (hashed at rest, 48
   hour expiry, 10 attempts per hour per account) and `consent: true`. There is no add-by-email and no
   way for someone to be added by someone else.
3. **Joining does not start sharing.** Sharing is a separate per-circle choice the member makes for
   themselves, can time-limit (1 to 1440 minutes), and can end at any moment. A guardian can never turn
   someone's sharing on; the endpoint only ever acts on the caller.
4. **Only the latest location is stored.** No trail. A fix older than 24 hours loses its coordinates
   ("last seen"), and rows older than 7 days are deleted. When a person shares with no circle, their stored
   location is deleted, and the server refuses (409) and stores nothing from a device that keeps sending.
5. **Activity and visibility.** Joining, starting and pausing sharing, leaving and removal appear in the circle's
   activity feed. `GET /me/visibility` describes current membership, not a verified immutable named-recipient grant.
6. **Always an exit.** A member can leave or erase everything (`DELETE /me/location`). Account deletion
   removes memberships, events about the person, invites they made and their location. A guardian can remove
   a member, which only reduces what is visible. A circle always keeps a guardian; the last person leaving
   deletes it.
7. **No internal ids leave the API.** Members are addressed by an opaque id unique to one circle. A
   non-member gets 404 (never 403) so circle ids cannot be probed.
8. **Legacy SOS position attachment.** The old protocol can attach a position; current safety clients
   use `include_location: false` and `view=safety`, so a manual SOS never includes a position.
   Do not treat a safety check-in or SOS as location authorization.
9. **Device protection status is opt-in and generic.** Off by default; when on, the circle sees "needs
   attention", never what was found, and never the scan detail.

Limits: 1 circle owned per account, 10 members, 10 places, 10 pending invites, 12 location updates per
minute, 3 SOS per 10 minutes. Events are kept 30 days.

## Current limitations and release gates

- The native capability explicitly reports GPS disabled. Historic API routes are retained for
  compatibility; their dynamic membership model is not a verified per-recipient consent grant.
  This draft proposes an epoch and migration that invalidate prior unbound flags and prevent old
  location disclosure; rollout requires rehearsal and new adult-recipient authority before release.
  Do not infer consent from an older membership or a device enrolment. The staged/test-only
  consent designs do not establish production sharing.
- No push notifications: the activity feed is polled. SOS is not emergency dispatch.
- Own-device GPS is local-only, separate from the account and Family circle.
- No guardian-for-minors or dependent location model; the supported circle participation requires
  each adult to join and act for themselves.
- Plan and account entitlements do not authorize location collection.

## Historical concept: lost and stolen phone response (not released)

The request is "full EDR" for a phone: isolate, ping location, scream mode and so on. What a phone allows
depends on the platform, and the same commands are an abuse toolkit, so this is a separate design with
its own safeguards and a separate review.

### Historical platform design considerations (not shipped functionality)

| Action | Android (Shield app, user-installed) | iOS |
|---|---|---|
| Locate | Yes: location permission, foreground service or push-woken. Works while the phone is on and online. | Not without an app that holds background location; no remote wake |
| Scream (loud alarm) | Yes: alarm audio stream at maximum volume, plays over silent mode. Needs the app to be woken (push) or running. | No |
| Lock with a message | Yes, once the owner grants Device Admin to the app | No (MDM only) |
| Isolate (cut network) | Partial: a local VPN that drops all traffic except the control channel. The user can switch it off in system settings unless the owner has set always-on and block-without-VPN. True isolation needs Device Owner (managed/enterprise phones) | No (MDM only) |
| Remote wipe | Only with Device Admin or Device Owner | No (MDM only) |
| Process-level EDR (kill process, collect artifacts, remote shell) | Not available to a user-installed app | No |

The table is a historical product feasibility discussion, not tested or approved implementation.
The current app has no remote locate, alarm, lock, wipe, isolation, session killing or background
GPS. It can offer an owner-directed connectivity-settings link for serious known indicators, which
does not change connectivity. Any future corporate containment requires standard verified
Android Enterprise management, independent authorization and physical-device validation.

### Safeguards (non-negotiable)

- **Owner-only for destructive actions.** Lock, isolate and (if ever built) wipe can be issued only by the
  person who registered the device, never by another family member, never by a guardian over an adult.
- **Family members get locate and scream only if the owner turns that on for that device**, per device,
  and the phone always shows a visible notice when another person triggers one.
- **Wipe is not in the first release.** It is irreversible and is the highest-risk command. If built, it
  needs a fresh MFA step-up, a delay with a cancel window, and the owner's confirmation on another device.
- **Stolen mode can only be set by the owner and only ended with step-up authentication**, so a thief
  holding an unlocked phone with the app signed in cannot cancel it.
- **Every command is logged** and visible to the device owner, with who issued it.
- **Commands expire** (a few minutes) and are single-use.
- **Delivery needs a channel.** FCM push is the right one and needs Firebase credentials this project
  does not have yet. Polling from a foreground service works as a stopgap at a battery cost.

## Atlas access

Atlas is a separate product from Family Shield. The Family Shield role does not include Atlas; Atlas
access is granted separately (the existing Atlas-only `soc` role, or the `shield_atlas` signup role that
bundles Atlas with basic Shield). The exact bundling still needs a decision.

## Release sequence

1. Released: native adult circles, invitations, visibility, pause/erase and location-free safety actions.
2. Released: separate local own-device maps on Android and the web; no account sharing.
3. Outstanding: verified adult named-recipient/session/device consent authority, legacy migration,
   private first-party view, physical tests and independent privacy review before sharing.
4. Separate concepts only: managed corporate asset location, watch integration and any supported
   device response; no guardian/dependent tracking or remote action is released.

## Native Android Family safety integration (released, GPS disabled)

Shield's personal-account app now has a Family screen, including circle creation, single-use adult
invitations and explicit self-consented joining, member list, sharing visibility, pause/erase, manual
check-in and SOS with **no location attachment**, acknowledgment and leaving. An enterprise-enrolled
app cannot open this screen. It uses real authenticated Family API calls; it does not fabricate member
or safety activity. No push delivery is claimed, and SOS is not a substitute for emergency services.

The Android client checks `GET /spyshield/family/location-capability` for the safety API version before family calls.
The endpoint reports GPS disabled; the client never calls the legacy position upload or map endpoint.
The ordinary Family safety screen has no location request, hidden background service or third-party map, while legacy sharing can still be paused or erased. The optional own-device foreground map is explicitly separate and never uploads or shares positions. `view=safety` strips place coordinates
from circle lists and SOS positions from history; `include_location: false` prevents the API from
attaching a previous fix to a manual SOS. Family responses are marked no-store. Native family
views are not stored and are cleared when backgrounded. Invitees must confirm adult self-consent
in the UI; this is not a verified guardian/minor model.

Actual cross-circle GPS is deliberately not released by this change. Before enabling even a
foreground adult sharing session, production needs a reviewed, session-bound, circle-scoped
lease that handles revocation and membership atomically (the current auth and family data
live in separate D1 databases), audience-change handling, a strict release capability,
a reviewed retention/deletion policy, authenticated/no-store reads, and a first-party private map. Public tile requests can expose the viewed location even if no coordinate appears in the API; never send real fix-derived bounds, tile URLs, geocoder queries or telemetry to an external service. Test that real-map views only use authorized first-party assets and make no third-party requests.
The separate synthetic disposable staging prototype does not establish production readiness.
Test only with synthetic API fixtures and mock transports; never send live coordinates or real
safety events as part of QA.

## Own-device GPS map preview (foreground only)

A separate Android screen permits an adult to review OS precise permission, then deliberately
press Start. It reads fresh own-phone GNSS fixes through Android LocationManager's GPS provider
only for up to five minutes, displays accuracy and the bundled offline Mauritius road/coastline
pack or generalized UK/Ireland and worldwide major-road/coastline overviews (outside coverage,
labeled coordinate grid), and clears on Stop, loss of focus/permission,
background, lock, timeout or GPS error. No location data is sent anywhere or stored; no remote
family/member viewing, remote start, background service or location history is included.

This foreground-only preview is **not** an emergency monitor, wandering or seizure safety product:
it intentionally stops when the screen locks or loses focus, and GNSS availability is not
guaranteed. Following physical validation, any future adult self-initiated, clearly visible,
time-bounded and revocable screen-locked sharing session requires separate consent/authority
review and live device testing, without remote start or passive tracking of anyone else. No child,
guardian-managed or dependant tracking path is provided by this preview.

The corresponding [web map](https://spyshield.basyrix.com/my-location) uses first-party public
assets loaded independently of the fix and a browser-permission local position watch. It does not
promise satellite GNSS. See [web map contract](shield-own-location-web.md) and [Android build,
coverage and validation details](../mobile/spyshield-android/README.md).
