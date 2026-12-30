# Rate limiting

Every TypeScript backend Worker runs `rateLimit()` from `services/shared/rate-limit.ts` before any route,
on Cloudflare Workers Rate Limiting bindings. They need no zone plan, unlike WAF rate-limit rules, which
the Free zone caps at one.

| Binding | Counts | Key | Default |
| --- | --- | --- | --- |
| `RL_GENERAL` | every request except `/health` and `OPTIONS` | client network (IPv4, or the /64 of an IPv6) | 600 per 60 s (900 to 1200 on the busiest dashboards' APIs) |
| `RL_STRICT` | login, signup, email verification, password reset, MFA, API keys, account and user changes | client network and endpoint class | 10 per 60 s on auth-api, 20 elsewhere |
| `RL_STRICT`, per account | login, password reset and signup, by mailbox | SHA-256 of the lower-cased address | same budget |

A request with no client address (one Worker calling another with an API key) is counted per hashed
credential. A refused request gets `429` with `Retry-After: 60`. An over-budget password reset gets the
same generic answer as any other address and sends no mail, so the limit reveals nothing about accounts.

## What it is, and is not

- Counters are per Cloudflare location and eventually consistent. This is flood and brute-force control,
  not an exact quota. The D1 lockouts in auth-api (5 failures, 15 minutes) remain the exact control.
- Cloudflare supports periods of 10 or 60 seconds only.
- A missing binding passes, so unit tests and local development run unlimited. `scripts/test/rate-limit-coverage.test.mjs`
  fails CI if a Worker lacks the bindings, the middleware, or a unique namespace id.
- If the limiter itself errors at runtime the request passes and the error is logged. An outage of the
  limiter must not become an outage of the platform.
- Not covered: the Rust Workers (`rust/`), the frontend Workers (static pages and proxying), and Workers
  that serve `*.pages.dev`. Frontends are reached through the zone, where WAF and DDoS protection apply.

## Tuning

Edit `simple = { limit, period }` in the Worker's `wrangler.toml`; nothing else changes. Keep each
`namespace_id` unique across all Workers: 2000s are `RL_GENERAL`, 3000s are `RL_STRICT`.
