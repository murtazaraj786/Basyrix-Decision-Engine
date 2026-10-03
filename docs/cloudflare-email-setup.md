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

## 1. Outbound: onboard the sending domain — done

**Status: done, confirmed end to end on 2026-10-03.** A live `POST /auth/password-reset/request`
to the operator's address returned 202 and the "Reset your Basyrix password" email arrived. Public DNS
has exactly the records this step creates, and a random subdomain returns NXDOMAIN, so they are not
a wildcard:

- `cf-bounce.basyrix.com` MX → `route{1,2,3}.mx.cloudflare.net`
- `cf-bounce.basyrix.com` TXT → `v=spf1 include:_spf.mx.cloudflare.net ~all`
- `cf-bounce._domainkey.basyrix.com` → DKIM key (separate from Email Routing's `cf2024-1` selector)

`_dmarc.cf-bounce.basyrix.com` has no record. That is fine: DMARC is inherited from the
organisational domain, `_dmarc.basyrix.com` (`p=reject`). DNS can't show whether the dashboard
lists the domain as verified, or whether a send succeeds -- the live send above settled that. If
delivery ever stops, rerun the outbound "Try it" below and check the Workers logs for
`email not delivered:`.

Original steps, kept for re-onboarding or another domain:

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

Mail sent to `support@basyrix.com` lands in the `inbound_email` table -- full body (text/html) and
attachments now parsed and stored (`services/auth-api/src/inbox.ts`, `postal-mime`), not just
metadata. Read it at **mail.basyrix.com** (admin-only, see [[basyrix-naming-convention]] /
`frontends/mail/`) rather than calling the API directly.

> **Reachability note (2026-08-10).** `mail.basyrix.com` was deployed but **NXDOMAIN** from
> 2026-08-08 until 2026-08-10: `wrangler deploy` creates the *Worker route* from `wrangler.toml`,
> but it does **not** create a DNS record, and a route only matches once the hostname already
> resolves to Cloudflare. Fixed by creating a proxied `CNAME mail.basyrix.com -> basyrix.com`.
> Use `.github/workflows/add-app-hostname.yml` when adding any future subdomain, and always load
> the hostname over HTTPS afterwards — a green deploy says nothing about reachability.

## 3. Admin webmail (mail.basyrix.com) -- one more one-time dashboard step

Independent of the Email Sending/Routing onboarding above.

**R2 (attachment storage) -- done, 2026-08-08.** R2 is now enabled on the account (was previously
untouched -- `r2_buckets_list` 403'd with `"Please enable R2 through the Cloudflare Dashboard"`,
error code 10042 -- fixed via **Cloudflare dashboard → R2 → Enable R2**) and the `mail-attachments`
bucket referenced by `services/auth-api/wrangler.toml`'s `[[r2_buckets]]` binding has been created
(via the Cloudflare API, confirmed live in `r2_buckets_list`). Nothing further needed here --
`wrangler deploy` will bind to the existing bucket.

**Forwarding destination -- not done.** The tool degrades gracefully without it: forwarding just
silently fails (logged, non-fatal, same pattern as everything else in this handler) until this is
set up. `message.forward(env.FORWARD_TO_ADDRESS)` in the `email()`
handler requires `FORWARD_TO_ADDRESS` to already be a **verified Email Routing destination
address** -- a different verification system from Email Sending domain onboarding (step 1 above).
Cloudflare dashboard → **Email Service → Email Routing → Destination addresses** → add + verify
the personal address that should receive the safety-net copy, then set `FORWARD_TO_ADDRESS` in
`services/auth-api/wrangler.toml`'s `[vars]` (commented out today) and redeploy.

## Try it

```bash
# Outbound -- works (step 1 is done):
curl -X POST https://auth.basyrix.com/auth/password-reset/request \
  -H "Content-Type: application/json" \
  -d '{"email":"m.rajulawalla@gmail.com"}'
# Check the inbox for a "Reset your Basyrix password" email with a working link.

# Inbound -- already works:
# Send any email to support@basyrix.com, then:
curl https://auth.basyrix.com/auth/inbound-email \
  -H "Cookie: session=<your admin session cookie>"
```
