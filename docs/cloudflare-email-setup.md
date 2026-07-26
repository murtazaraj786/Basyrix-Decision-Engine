# Setting up Cloudflare Email Service

The code side (`services/auth-api/src/mailer.ts`, `src/inbox.ts`, the `email()` handler, the
`[[send_email]]` binding in `wrangler.toml`) is deployed and live. This doc covers the two
separate onboarding steps Cloudflare requires before it actually delivers mail — Email Sending
(outbound) and Email Routing (inbound) are onboarded independently, per domain, even though
they're both part of "Cloudflare Email Service."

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
$0.35/1,000 after that — outbound to *any* recipient works once the sending domain is onboarded
(step 1 below), not just verified addresses. Inbound (Email Routing) is free and unlimited on
every plan regardless.

## 1. Outbound: onboard the sending domain — still manual, not yet done

**Status: not done.** Password reset (`POST /auth/password-reset/request`) will keep silently
no-op'ing delivery (logged, not surfaced — see `mailer.ts`) until this step happens.

1. Cloudflare dashboard → **Compute & AI → Email Service → Email Sending**.
2. **Onboard Domain** → select `basyrix.com`. Cloudflare adds its own MX/SPF/DKIM/DMARC records to
   a `cf-bounce.basyrix.com` subdomain automatically — no manual DNS entry needed.
3. Wait for the domain to show verified (usually 5–15 minutes). Once verified, `env.EMAIL.send()`
   delivers to any recipient.

No confirmed API/CI path for *this specific* onboarding step (unlike Email Routing below, which
does have one) — has to be the dashboard button.

## 2. Inbound: Email Routing — done

**Status: done**, both parts:

- Email Routing enabled on `basyrix.com` via the dashboard (**Email Service → Email Routing →
  Enable**) — auto-provisioned the MX/SPF/DKIM records for routing, separate from the outbound
  ones in step 1.
- A routing rule sending `support@basyrix.com` into the `auth-api` Worker's `email()` handler was
  created via `.github/workflows/setup-email-routing.yml` (`workflow_dispatch`, re-runnable with a
  different `local_part`/`worker_name` for additional addresses).

**Permission gotcha, worth knowing if this needs touching again**: the Cloudflare API token
permission named **"Email Routing Rules"** (Zone-level) governs the `/email/routing/rules`
sub-resource — creating/listing rules — but does **not** cover the top-level
`/zones/{id}/email/routing` enable/settings endpoint, which 403'd repeatedly even with a
freshly-rolled token that had that permission and the right zone scope. Root-caused by testing the
two endpoints in isolation, not assumed. The workflow only calls the `/rules` endpoint now; enable
stays a one-time dashboard action.

Mail sent to `support@basyrix.com` lands in the `inbound_email` table (metadata only — see
`services/auth-api/src/inbox.ts` for why body parsing is deliberately out of scope). View it via
`GET https://auth.basyrix.com/auth/inbound-email` (admin session required).

## Try it

```bash
# Outbound -- only works once step 1 above is done:
curl -X POST https://auth.basyrix.com/auth/password-reset/request \
  -H "Content-Type: application/json" \
  -d '{"email":"m.rajulawalla@gmail.com"}'
# Check the inbox for a "Reset your Basyrix password" email with a working link.

# Inbound -- already works:
# Send any email to support@basyrix.com, then:
curl https://auth.basyrix.com/auth/inbound-email \
  -H "Cookie: session=<your admin session cookie>"
```
