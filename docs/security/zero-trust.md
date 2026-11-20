# Basyrix Zero Trust perimeter

Owner decision (2026-11-20): every internal app sits behind Cloudflare Zero Trust (Access).
Atlas, Basyrix Shield and the marketing site stay public, so customers and Shield users never
meet an Access wall, and public signup keeps working on spyshield.basyrix.com and atlas.basyrix.com.

Access is a perimeter, not a login. Behind it, every app still requires its own Basyrix session
(password + MFA). An Access identity never creates or upgrades a session, as decided on 2026-10-18
([authentication-review.md](authentication-review.md)).

## What is behind Access

| App | Host | Bypass paths |
| --- | --- | --- |
| SecOps | secops.basyrix.com | `/ingest/torq/*`, `/ingest/misp/indicator` (machine callers; secops-portal checks their ingest key) |
| Decision Engine | deceng.basyrix.com | none |
| Council | council.basyrix.com | none |
| Hyper-Automation | auto.basyrix.com | none |
| Operate | operate.basyrix.com | none |
| Mail | mail.basyrix.com | `/secure.html`, `/mail/secure/*` (external recipients of secure messages) |
| Labs | labs.basyrix.com, sandbox.basyrix.com | none |

Public, not behind Access: atlas.basyrix.com, spyshield.basyrix.com, basyrix.com.

## How it is enforced

1. **At the edge.** One Access application per host above, with an Allow policy for the people who
   should reach internal apps (your identity provider group, with MFA required), and for Mail a
   second application or Bypass policy on the two secure-link paths.
2. **In the Worker.** `frontends/shared/access-perimeter.js` wraps each internal app. It verifies the
   `Cf-Access-Jwt-Assertion` header (or `CF_Authorization` cookie) as RS256 against
   `https://<team>/cdn-cgi/access/certs`, and checks the AUD tag, expiry, not-before and issuer.
   This matters because every Worker also answers on its `*.workers.dev` hostname, which Access
   never sees. Fails closed: no token, a bad token or unreachable signing keys all get 403.

## Live configuration (created 2026-11-20)

Team domain `basyrix.cloudflareaccess.com`, login by email one-time PIN. Access group
**Basyrix internal staff** (the two platform admins) is the only Allow policy, "Basyrix staff only",
24h session. Ten self-hosted applications: one per host above, plus two Bypass applications for the
Mail secure-link paths and the SecOps machine ingest paths. Each frontend's `wrangler.toml` carries
its AUD tag with `ACCESS_REQUIRED = "true"`.

Seats: Zero Trust counts a seat for each person who signs in through Access (or enrolls WARP).
Public sites, Bypass paths and service tokens use none, so customers and Shield users never consume
seats. Today that is 2 of the 50 on the free plan. Machine clients that ever need an Access-protected
path should use an Access service token, which also uses no seat.

## Switching it on (reference)

The code is deployed in pass-through mode until two vars are set, so deploying it changes nothing on
its own.

1. Zero Trust dashboard, Access, Applications: add a **Self-hosted** application for each host in the
   table. Copy each one's **Application Audience (AUD) tag**.
2. Note the team domain (Settings, Custom pages: `<team>.cloudflareaccess.com`).
3. In each internal frontend's `wrangler.toml` `[vars]` (`frontends/{secops,deceng,council,auto,operate,mail,labs}`):

   ```toml
   ACCESS_TEAM_DOMAIN = "<team>.cloudflareaccess.com"
   ACCESS_AUD = "<that host's AUD tag>"   # Labs: both AUD tags, comma-separated
   ACCESS_REQUIRED = "true"               # a missing config then answers 503 instead of passing
   ```

4. Deploy, then check from a private window: each internal host shows the Access login, and a
   request straight to `<app>.basyrix.workers.dev` answers 403 `access_required`.
   `https://mail.basyrix.com/secure.html` must still open without Access.

Both values are public identifiers, not secrets.
