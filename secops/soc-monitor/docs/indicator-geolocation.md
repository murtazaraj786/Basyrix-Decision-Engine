# Indicator geolocation

How the SecOps globe and 2D map decide where to put a marker.

## What changed, and why

The map used to plot **every** indicator, at coordinates invented in the browser: a coarse
`US`/`EU`/`APAC` bucket from feed metadata, jittered by a hash of the indicator's id
(`REGION_COORDS` / `stableHash` / `hashUnit`, since deleted from `app/monitor.html`).

Two problems. With URLhaus and ThreatFox carrying thousands of indicators, the result was a dense
field of unreadable markers. Worse, it was quietly misleading — a plotted point reads as *"this is
where it is"*, and none of those positions meant anything.

Now:

- **Nothing is plotted until you select an indicator.** Search, pick one, and only that one is
  plotted, with the view flying to it.
- **The position is real**, resolved on demand by the backend.

## The pipeline

`GET /indicators/:id/geo` (`secops/soc-monitor/worker/src/geo.ts`):

1. **Extract a host** from the indicator value. Values arrive as bare IPs, bare domains, or full
   URLs — URLhaus is URL-heavy — so a URL is parsed down to its hostname. A file hash returns
   nothing, because a hash has no location.
2. **Resolve to an IP.** A bare IP is used as-is. A hostname goes through Cloudflare's
   DNS-over-HTTPS JSON endpoint (`1.1.1.1`, keyless) for its first `A` record.
   *This is forward DNS (name → address), not reverse DNS (address → name).*
3. **Geolocate the IP** via a keyless provider — `freeipapi.com` by default, overridable with the
   `GEOIP_API_URL` var.
4. **Cache by IP** in the `geo_cache` D1 table for 7 days.

The response is either `{located: true, ip, lat, lng, country, city, provider, cached}` or
`{located: false, detail}`. **`located: false` is a normal answer**, not an error — the UI says so
rather than inventing a position.

## Why server-side

- The provider stays swappable via one env var, with no client change and no redeploy of the page.
- Results are cached centrally, so a shared free-tier rate limit isn't burned per page view.
- **The page's CSP never needs a third-party host.** The browser only ever talks to this Worker,
  which is why `app/_headers` can keep `connect-src 'self'` for the dashboard.

## Accuracy caveats — worth knowing before trusting a marker

- **IP geolocation locates the hosting network, not a person.** It is approximate by nature, which
  is why the detail card always shows the resolved IP and which provider answered.
- **CDN-fronted domains resolve to the CDN edge, not the origin.** Anything behind Cloudflare,
  Akamai or Fastly will plot at an edge PoP. For threat intel this is a real limitation: a lot of
  malicious infrastructure hides behind a CDN, and the map will honestly show the edge.
- **Multiple `A` records.** Round-robin and load-balanced domains resolve differently per lookup;
  the first `A` record wins, so the plotted point is one of several valid answers.
- **Fast-flux / DGA domains** rotate infrastructure constantly, so any location is a point-in-time
  snapshot. The cache is keyed on the *resolved IP*, not the domain, so a re-resolve does pick up
  new infrastructure.
- **`0,0` is treated as unlocatable.** Providers often return Null Island instead of an error when
  they can't place an IP; plotting it would drop markers in the Gulf of Guinea.

## Related fix

The dark 2D basemap silently failed to render for a while. The cause was not map code: `app/_headers`
allowed `tile.openstreetmap.org` but never `basemaps.cartocdn.com`, which the basemap was switched
to — so every dark tile request was blocked by CSP. The four CARTO subdomains are now allowed in
`img-src`/`connect-src`.
