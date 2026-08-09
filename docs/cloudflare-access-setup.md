# Setting up Cloudflare Access for admin login

This is a one-time manual setup in the Cloudflare dashboard — there's no API/CI path for it in
this repo, so it has to be done by hand. Takes about 5 minutes.

## 1. Enable Zero Trust (if not already)

1. Cloudflare dashboard → **Zero Trust** (left sidebar).
2. If prompted to choose a plan, pick **Free** (up to 50 users, includes Access + One-Time PIN).
3. Pick a team name if asked — this becomes your team domain: `<team-name>.cloudflareaccess.com`.
   Write this down; it's the `ACCESS_TEAM_DOMAIN` value below.

## 2. Add One-Time PIN as a login method

1. Zero Trust dashboard → **Settings → Authentication → Login methods**.
2. Add **One-Time PIN** if it isn't already listed (it usually is by default). This is
   Cloudflare's own hosted email-code login — no external identity provider involved.

## 3. Create the Access application

1. Zero Trust dashboard → **Access → Applications → Add an application**.
2. Choose **Self-hosted**.
3. **Application name**: `Basyrix Admin Login` (or anything).
4. **Session duration**: whatever you're comfortable with (e.g. 24 hours) — this only gates the
   one-time `/access-login` call, not the whole dashboard session (that's handled by Basyrix's own
   session cookie afterward), so it doesn't need to be long.
5. **Application domain**: set this to exactly
   `secops.basyrix.com` with path `/auth/access-login`
   (Basyrix's login page links to this exact URL — see the "Admin sign-in via Cloudflare Access"
   link on `/login.html`). Only this one path on this one hostname is gated; every other route on
   `secops.basyrix.com` and the other three subdomains is untouched by Access.
6. Continue to the policy step.

## 4. Create the policy (your email only)

1. **Policy name**: `Admin only`.
2. **Action**: Allow.
3. **Configure rules → Include**: rule type **Emails**, value: your own email
   (`m.rajulawalla@gmail.com`, or whichever address you want as the platform admin).
4. Save the application.

## 5. Get the Audience (AUD) tag

1. Open the application you just created → **Overview** tab.
2. Copy the **Application Audience (AUD) Tag** shown there — a long hex string.

## 6. Wire the two values into auth-api

Edit `services/auth-api/wrangler.toml` and uncomment/fill in:

```toml
[vars]
ACCESS_TEAM_DOMAIN = "<team-name>.cloudflareaccess.com"   # from step 1
ACCESS_AUD = "<the AUD tag>"                               # from step 5
```

Commit, push to `main`, and let `deploy-workers.yml` redeploy `auth-api` — that's all the app-side
config needed. No secret rotation required for this part (neither value is sensitive on its own).

## 7. Try it

Visit `https://secops.basyrix.com/auth/access-login` directly. Cloudflare Access should intercept
with a "Enter your email" / one-time-code challenge before the request ever reaches auth-api. Enter
your allowed email, check for the code, enter it — Access then forwards the (now Access-approved)
request through, auth-api verifies the JWT, creates your admin account on first visit (no password
involved), and redirects you into the dashboard already logged in.

## How this relates to password login

Both paths coexist:

- **Password** (`/login.html`, `/auth/signup`, `/auth/login`): the general-purpose path, open to
  anyone who signs up. Uses **600k** PBKDF2-HMAC-SHA256 iterations — OWASP's current minimum for
  SHA-256. (This doc previously said 210k, quoting the code's own mislabelled constant; 210k is
  OWASP's figure for SHA-**512**. Corrected 2026-08-08.) This account was briefly on Workers Free
  (10ms CPU cap, forcing a temporary drop to 40k) but has since moved to Workers Paid, so the full
  work factor applies. See `services/shared/auth/crypto.ts`.
- **Cloudflare Access** (`/auth/access-login`, set up above): sidesteps that problem entirely for
  whichever email(s) you add to the policy, since Cloudflare's own edge does the authentication —
  no password is ever set or checked for an Access-provisioned account.

Both produce the exact same kind of app session cookie once established, so every other service
(secops-api, and any future service wired to `services/shared/auth`) treats them identically —
nothing downstream needs to know which path was used.

## MFA does not apply to Access accounts

Password accounts can enable TOTP MFA (authenticator app) from Profile Settings → Multi-factor
auth. An **Access-provisioned account cannot** — `POST /auth/mfa/enroll` returns 409 for it, on
purpose:

- `/auth/access-login` never checks `mfa_enabled_at`, so enabling MFA would set a flag that does
  nothing on the only login path that account actually uses; and
- `POST /auth/mfa/disable` requires the current password to confirm identity, and these accounts
  have no password — so once enabled it could never be turned off through the API.

This isn't a downgrade: Access already enforces its own second factor via the One-Time-PIN policy
configured above. See `docs/auth.md` for the full auth model.
