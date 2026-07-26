# Setting up Cloudflare Email Service

Like `docs/cloudflare-access-setup.md`, this is a one-time manual setup in the Cloudflare dashboard
— there's no API/CI path for onboarding a sending domain, so it has to be done by hand.

The code side (`services/auth-api/src/mailer.ts`, `src/inbox.ts`, the `email()` handler, the
`[[send_email]]` binding in `wrangler.toml`) is already deployed and works without any of this —
it just silently can't deliver outbound mail, and won't receive inbound mail, until you do the
steps below.

## Why not just send email from a Worker directly

Two hard platform limits, not a missing feature:

1. **Workers cannot open outbound TCP connections on port 25.** SMTP submission needs that port;
   it's blocked at the runtime level.
2. **Even if it weren't blocked, it wouldn't deliver.** Gmail/Outlook require a static sending IP
   with a matching reverse-DNS (PTR) record, SPF/DKIM/DMARC alignment, and IP warm-up history.
   Workers run on Cloudflare's shared anycast network — there's no IP to set a PTR record for.

Cloudflare Email Service is Cloudflare's own answer to this: it owns the MTA, DKIM signing, and IP
reputation, and you call it via `env.EMAIL.send()` from a Worker. That's what `mailer.ts` uses.

## Cost

| | Workers Free | Workers Paid ($5/mo) |
|---|---|---|
| Inbound (Email Routing) | Unlimited, free | Unlimited, free |
| Outbound to **your own verified addresses** | Free, unlimited, no quota | Free |
| Outbound to **any recipient** | Not available | 3,000/month included, then $0.35/1,000 |

This means password-reset email works for your own admin address on Free plan today, once you do
the steps below — and starts working for real customer self-service the moment the account moves
to Workers Paid, with no code change.

## 1. Onboard the sending domain (outbound)

1. Cloudflare dashboard → **Compute & AI → Email Service** (or **Email Routing**, same product).
2. **Onboard Domain** → select `basyrix.com`.
3. Cloudflare shows SPF and DKIM DNS records to add. Since `basyrix.com` is already on Cloudflare
   DNS, add them there — propagation is usually 5–15 minutes.
4. Wait for the domain to show as verified in the dashboard before testing sends.

## 2. Verify your own address (works on Free plan immediately)

1. **Email Service → Email Routing → Destination Addresses**.
2. Add `m.rajulawalla@gmail.com` (or whichever address you want reset mail to actually reach while
   testing) and confirm the verification email.
3. On Workers Free, sends to this address now work at zero cost, no quota, immediately — this is
   enough to prove the whole password-reset flow end to end before spending anything.

## 3. Add the inbound routing rule (free, unlimited, any plan)

To make `support@basyrix.com` (or any address) land in the `email()` handler already deployed in
`auth-api`:

1. **Email Service → Email Routing → Routing Rules → Create address**.
2. Address: whatever you want to receive, e.g. `support@basyrix.com`.
3. Action: **Send to a Worker** → select `auth-api`.
4. Save. Mail sent to that address now shows up as a row in the `inbound_email` table — view it via
   `GET https://auth.basyrix.com/auth/inbound-email` (admin session required).

Nothing is auto-forwarded or auto-replied to yet — see `services/auth-api/src/inbox.ts` for why
that's deliberately out of scope for now (metadata-only log, no MIME body parsing, no concrete
consumer for the body yet).

## 4. Try it

```bash
# Outbound: trigger a real password reset for your verified address
curl -X POST https://auth.basyrix.com/auth/password-reset/request \
  -H "Content-Type: application/json" \
  -d '{"email":"m.rajulawalla@gmail.com"}'
# Check your inbox for a "Reset your Basyrix password" email with a working link.

# Inbound: send any email to whatever address you routed in step 3, then:
curl https://auth.basyrix.com/auth/inbound-email \
  -H "Cookie: session=<your admin session cookie>"
```

## 5. Move to Workers Paid when ready

No code or config change needed. Once the account is on Workers Paid, `env.EMAIL.send()` starts
succeeding for *any* recipient, not just verified destination addresses — real customer
self-service password reset starts working the moment the plan changes.

This is also the same upgrade that lifts the Workers Free 10ms CPU cap currently forcing PBKDF2
down to 40,000 iterations (see the comment above `PBKDF2_ITERATIONS` in
`services/shared/auth/crypto.ts`) — one upgrade closes both open items.
