# Family Shield

> **Recipient consent correction (review-only until trusted authority is available):** This design document includes previous functionality and future plans. The current API now refuses legacy sharing activation and location updates (409), reports no active sharing, hides all latest location/last-seen/battery output, suppresses location-derived arrival/leave/low-battery events and strips historical/new SOS position attachments. Circle membership, location-free check-ins/SOS/ack, explicit pause and erase and ordinary retention remain available. Prior consent cannot establish an immutable recipient or verified session. Do not re-enable the compile-time freeze: replace legacy paths only after reviewed named-adult consent authority and authenticated integration, and communicate the compatibility change before release. A one-time additive migration atomically clears unbound prior flags, preserving stored rows for normal retention/explicit deletion. Per-circle epoch and membership triggers atomically clear sharing on join, leave or identity/name/role change and clean up removed circle epochs. The authenticated `GET /circles/:id/consent-review` returns opaque current candidate IDs/names and the membership epoch together, not verified adult identities, selected grants or positions. The companion POST only checks an explicitly self-attested adult's selected opaque candidate IDs against that current epoch in the same authority snapshot and returns a non-persistent review status; stale/replayed membership cannot grant anything. It cannot activate sharing. The deployment needs a maintenance freeze to prevent mixed old/new Workers, staged D1 migration and rollback rehearsal, reviewed user communication about re-consent, and an adult-verified, session-bound single-authority grant before restoring GPS. Do not roll back to an old permissive Worker; keep fail-closed.

Consent-based location sharing, safety monitoring and (planned) lost-and-stolen phone response for a
household, built on Basyrix Shield. This document is the contract: what exists, the rules it must keep,
and what is planned. Code: `services/spyshield-api/src/family.ts`, tests: `test/family.test.ts`.

## Why the rules are strict

Shield exists to find stalkerware. A feature that shares a phone's location, or acts on a phone remotely,
is the same capability a stalker or a coercive partner wants. So the design assumes the worst person is
using it and makes the harmful uses impossible, not just discouraged.

## What exists now (the API)

All routes are under `/spyshield/family`, require a signed-in **session** (API keys get 401), and are
available to any account with the Shield surface.

| Area | Routes |
|---|---|
| Circles | `POST /circles`, `GET /circles` |
| Consent | `POST /circles/:id/invites` (guardian), `POST /invites/accept` (needs `consent: true`) |
| Sharing | `POST /circles/:id/me/sharing`, `POST /circles/:id/me/protection-sharing`, `GET /me/visibility`, `DELETE /me/location` |
| Location | `POST /location`, `GET /circles/:id/map` |
| Places | `POST/DELETE /circles/:id/places` (guardian) |
| Safety | `POST /circles/:id/sos`, `POST /circles/:id/checkin`, `GET /circles/:id/events`, `POST /circles/:id/events/:eid/ack` |
| Leaving | `DELETE /circles/:id/me`, `DELETE /circles/:id/members/:memberId` (guardian) |

## Rules the code enforces (each has a test)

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
5. **Nothing is covert.** Joining, starting and pausing sharing, leaving and removal appear in the circle's
   activity feed. `GET /me/visibility` names exactly who can see the caller right now.
6. **Always an exit.** A member can leave or erase everything (`DELETE /me/location`). Account deletion
   removes memberships, events about the person, invites they made and their location. A guardian can remove
   a member, which only reduces what is visible. A circle always keeps a guardian; the last person leaving
   deletes it.
7. **No internal ids leave the API.** Members are addressed by an opaque id unique to one circle. A
   non-member gets 404 (never 403) so circle ids cannot be probed.
8. **SOS is the one explicit exception to "only while sharing":** the position in an SOS is shared because
   the person pressed the button, and it does not turn tracking on.
9. **Device protection status is opt-in and generic.** Off by default; when on, the circle sees "needs
   attention", never what was found, and never the scan detail.

Limits: 1 circle owned per account, 10 members, 10 places, 10 pending invites, 12 location updates per
minute, 3 SOS per 10 minutes. Events are kept 30 days.

## Known gaps in what exists

- Coordinates are stored in D1 without application-level encryption (Cloudflare encrypts at rest). The
  exposure is limited by storing only the latest fix and deleting it when sharing stops.
- No push notifications: the activity feed is polled. Push needs FCM credentials.
- Shield's privacy page still says location is country-level only. It must be updated before this ships to
  users, together with the pages.
- No guardian-for-minors model yet. Today every member is an adult consenting for themselves.
- The plan gating is not decided: every account with the Shield surface can create a circle.

## Planned: lost and stolen phone response

The request is "full EDR" for a phone: isolate, ping location, scream mode and so on. What a phone allows
depends on the platform, and the same commands are an abuse toolkit, so this is a separate design with
its own safeguards and a separate review.

### What is feasible on a phone, honestly

| Action | Android (Shield app, user-installed) | iOS |
|---|---|---|
| Locate | Yes: location permission, foreground service or push-woken. Works while the phone is on and online. | Not without an app that holds background location; no remote wake |
| Scream (loud alarm) | Yes: alarm audio stream at maximum volume, plays over silent mode. Needs the app to be woken (push) or running. | No |
| Lock with a message | Yes, once the owner grants Device Admin to the app | No (MDM only) |
| Isolate (cut network) | Partial: a local VPN that drops all traffic except the control channel. The user can switch it off in system settings unless the owner has set always-on and block-without-VPN. True isolation needs Device Owner (managed/enterprise phones) | No (MDM only) |
| Remote wipe | Only with Device Admin or Device Owner | No (MDM only) |
| Process-level EDR (kill process, collect artifacts, remote shell) | Not available to a user-installed app | No |

So a consumer Family Shield can deliver locate, scream, lock-with-message and best-effort isolation on
Android. Full EDR (including reliable isolation and wipe) is an enterprise capability that needs Android
Enterprise device-owner enrollment, which fits Shield for Business, not a family plan. iOS cannot be done
without MDM.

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

## Delivery plan

1. This API (circles, consent, location, places, SOS, events) with tests.
2. Web pages: Family Shield landing, consumer pages split from the business view, circle app (map,
   members, places, SOS), and the privacy page update.
3. Android: foreground location service with a persistent notification, sharing controls, SOS.
4. Lost and stolen phone response (the section above) as its own design review and PR.

## Native Android Family safety integration (unreleased)

Shield's personal-account app now has a Family screen, including circle creation, single-use adult
invitations and explicit self-consented joining, member list, sharing visibility, pause/erase, manual
check-in and SOS with **no location attachment**, acknowledgment and leaving. An enterprise-enrolled
app cannot open this screen. It uses real authenticated Family API calls; it does not fabricate member
or safety activity. No push delivery is claimed, and SOS is not a substitute for emergency services.

The Android client checks `GET /location-capability` for the safety API version before family calls.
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
pack (outside coverage, labeled coordinate grid), and clears on Stop, loss of focus/permission,
background, lock, timeout or GPS error. No location data is sent anywhere or stored; no remote
family/member viewing, remote start, background service or location history is included.

This foreground-only preview is **not** an emergency monitor, wandering or seizure safety product:
it intentionally stops when the screen locks or loses focus, and GNSS availability is not
guaranteed. Following physical validation, any future adult self-initiated, clearly visible,
time-bounded and revocable screen-locked sharing session requires separate consent/authority
review and live device testing, without remote start or passive tracking of anyone else. No child,
guardian-managed or dependant tracking path is provided by this preview.
