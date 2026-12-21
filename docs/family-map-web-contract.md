# Family Shield web map contract (not released)

The adapter at `app/spyshield-web/family-map-client.mjs` is inert until a signed-in
view calls it. Production host routing is already configured:
`spyshield.basyrix.com/spyshield/family/*` forwards to the TypeScript
`SPYSHIELD_API` service. Do not point the Family map at the Business fleet,
the endpoint preview, or the consumer homepage's sample data.

- The API requires the caller's own signed-in session cookie (no API keys),
  an approved account, and membership of the requested circle. Use
  same-origin requests only; no cross-origin proxy or public share link.
- `readCircle(id, signal)` returns own circle metadata, safe places, current
  member state and event text. Only a fresh, actively shared fix contains
  a member position. Use `expireFamilyMapMember` at the supplied expiry
  and remove pins immediately on pause, erase, logout, failed auth, failed
  refresh, or leaving the map. Keep only the currently displayed snapshot,
  abort superseded requests, call `clear()` on teardown, and clear the UI.
  Never persist map results, event details, pins or tile addresses in URL,
  console, browser storage, analytics, replay, or the service worker.
- Use `startMySharing` only behind a deliberate and explained self-consent
  action. It enables visibility; it does **not** capture or send location.
  Pause is per-circle; Stop everywhere and erase is account-wide. A
  caregiver can't opt in another adult. The current server has no parental
  guardian/minor consent model and no location trail. The server can retain
  an explicitly shared SOS event snapshot under its existing event policy;
  this view omits those coordinates so event history does not become a trail.
- With real coordinates, use only a first-party map renderer and tile service
  authorized for this view, never a public tile, geocoder or routing provider.
  Do not fall back to a third-party street map. Keep fixtures clearly synthetic
  and separate from live responses.

Before public route wiring: update the Shield privacy notice (it currently
describes country-level location); verify authenticated/no-store responses at the
public Worker, including shared-edge cache and service worker behaviour; document
tile server request logging, retention and scoped authorization; set a page-specific
CSP that permits only the required first-party script and network sources and no
analytics on the sensitive view; check release behaviour on mobile with synthetic
data. Verify the same-origin mutation guard on the public service. No live location,
device geolocation, real SOS, route registration, or deployment is part of this patch.

Run mock-only tests with `node --test app/test/family-map-client.test.mjs`.
