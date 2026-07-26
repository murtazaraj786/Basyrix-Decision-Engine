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

This account is on **Workers Paid** ($5/month), which includes 3,000 outbound emails/month, then
$0.35/1,000 after that — outbound to *any* recipient works once the domain is onboarded below, not
just verified addresses. Inbound (Email Routing) is free and unlimited on every plan regardless.

For reference, the Workers Free-plan behavior this account previously had: outbound to arbitrary
recipients isn't available at all — only to individually verified destination addresses on the
account, free and unlimited. Useful to know if this ever runs on a Free-plan account again.

## 1. Onboard the sending domain (outbound)

1. Cloudflare dashboard → **Compute & AI → Email Service** (or **Email Routing**, same product).
2. **Onboard Domain** → select `basyrix.com`.
3. Cloudflare shows SPF and DKIM DNS records to add. Since `basyrix.com` is already on Cloudflare
   DNS, add them there — propagation is usually 5–15 minutes.
4. Wait for the domain to show as verified in the dashboard before testing sends. Once verified,
   `env.EMAIL.send()` can deliver to any recipient, not just verified destination addresses.

## 2. (Optional) Verify a destination address for testing

Only needed if you want to test sends *before* domain onboarding finishes, or on a Free-plan
account. **Email Service → Email Routing → Destination Addresses** → add an address → confirm the
verification email. Not required on this account once step 1 is done.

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
# Outbound: trigger a real password reset for any email address
curl -X POST https://auth.basyrix.com/auth/password-reset/request \
  -H "Content-Type: application/json" \
  -d '{"email":"m.rajulawalla@gmail.com"}'
# Check the inbox for a "Reset your Basyrix password" email with a working link.

# Inbound: send any email to whatever address you routed in step 3, then:
curl https://auth.basyrix.com/auth/inbound-email \
  -H "Cookie: session=<your admin session cookie>"
```
