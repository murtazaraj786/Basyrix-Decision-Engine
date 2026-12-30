/**
 * Request rate limiting for every backend Worker, on Cloudflare's Workers Rate Limiting bindings
 * (no zone plan needed, unlike WAF rate-limit rules, which the Free zone caps at one).
 *
 * Two budgets per Worker, each its own [[ratelimits]] binding because a binding has one fixed
 * limit and period:
 *   RL_GENERAL  every request, keyed by client network
 *   RL_STRICT   credential and account endpoints (login, signup, password reset, MFA, API keys),
 *               keyed by client network and endpoint class
 * Handlers that know who is being attacked, not just who is attacking, add a per-account key with
 * limitAccount(), so a botnet cannot spread guesses at one mailbox across many addresses.
 *
 * Counters are per Cloudflare location and eventually consistent, so this is flood and brute-force
 * control, not an exact quota. The D1 lockouts in auth-api remain the exact, global control.
 *
 * A missing binding means "not configured here" and the request passes (unit tests and local dev run
 * without bindings); services/contract-tests-style coverage is enforced by
 * scripts/test/rate-limit-coverage.test.mjs, which fails CI if a deployed Worker lacks them. A
 * binding that errors at runtime also passes: an outage of the limiter must not become an outage of
 * the platform, and the D1 lockouts still stand behind it.
 */
export interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}
export interface RateLimitEnv {
  RL_GENERAL?: RateLimiter;
  RL_STRICT?: RateLimiter;
}
/** Structural subset of a Hono Context, for the same reason as MinimalContext in auth/middleware.ts. */
export interface RateLimitContext {
  req: { header(name: string): string | undefined; path: string; method: string };
  env: RateLimitEnv;
}

/** Paths that must always answer, for uptime monitors and Cloudflare health checks. */
const EXEMPT = /\/health$/;

/**
 * Credential, account and destructive endpoints, by class. A class, not the raw path, is the key, so rotating
 * between /login and /login/mfa cannot buy extra guesses per class. Matched on the path with any
 * /auth or /mail base removed.
 */
const STRICT: ReadonlyArray<readonly [string, RegExp]> = [
  ["login", /^\/(login|login\/mfa|login\/mfa-enroll(\/confirm)?)$/],
  ["signup", /^\/(signup|signup\/spyshield|verify-email|verify-email\/resend)$/],
  ["reset", /^\/password-reset\/(request|confirm)$/],
  ["mfa", /^\/mfa\/(enroll|confirm|recovery-codes|disable)$/],
  ["apikeys", /^\/api-keys(\/[^/]+)?$/],
  ["account", /^\/(account\/delete|tenants\/[^/]+\/delete|tenants\/[^/]+|users|users\/[^/]+|users\/[^/]+\/invite|settings)$/],
];

export function strictClass(path: string, method: string): string | null {
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return null;
  const bare = path.replace(/^\/(auth|mail)(?=\/)/, "").replace(/\/+$/, "") || "/";
  for (const [name, pattern] of STRICT) if (pattern.test(bare)) return name;
  return null;
}

/** The network a request comes from: the IPv4 address, or the /64 of an IPv6 one. */
export function networkBucket(ip: string): string {
  if (!ip.includes(":")) return ip;
  const [head, tail = ""] = ip.toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right] : left;
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

async function digest(value: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  return Array.from(bytes.slice(0, 12), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Who to count. The Cloudflare edge sets cf-connecting-ip and overwrites any client-supplied value,
 * and every backend is reached only through the edge or a service binding, which forwards the
 * header. A request with no address (a Worker calling another with an API key) is counted per key,
 * hashed so no credential reaches a counter name; with neither it shares one "unknown" bucket.
 */
export async function clientKey(c: Pick<RateLimitContext, "req">): Promise<string> {
  const ip = c.req.header("cf-connecting-ip");
  if (ip) return `ip:${networkBucket(ip.trim())}`;
  const credential = c.req.header("x-api-key") ?? c.req.header("authorization");
  return credential ? `cred:${await digest(credential)}` : "ip:unknown";
}

export const RATE_LIMIT_RETRY_AFTER_SECONDS = 60;

export function rateLimited(scope: string): Response {
  return new Response(JSON.stringify({ detail: "too many requests, slow down and retry shortly", scope, retry_after: RATE_LIMIT_RETRY_AFTER_SECONDS }), {
    status: 429,
    headers: { "content-type": "application/json", "retry-after": String(RATE_LIMIT_RETRY_AFTER_SECONDS), "cache-control": "no-store" },
  });
}

async function allowed(limiter: RateLimiter | undefined, key: string): Promise<boolean> {
  if (!limiter) return true;
  try { return (await limiter.limit({ key })).success; }
  catch (error) { console.error("rate limiter unavailable, request allowed", error instanceof Error ? error.message : "error"); return true; }
}

/**
 * Per-account budget for handlers that know the target: `limitAccount(c.env, "login", email)`.
 * The identifier is hashed, so an email address never appears in a counter name. Returns a 429
 * Response to send, or null to carry on.
 */
export async function limitAccount(env: RateLimitEnv, scope: string, identifier: string): Promise<Response | null> {
  const key = `acct:${scope}:${await digest(identifier.trim().toLowerCase())}`;
  return (await allowed(env.RL_STRICT, key)) ? null : rateLimited(`account:${scope}`);
}

/** Middleware: `app.use("*", rateLimit())` before anything else, so a flood costs the least. */
export function rateLimit() {
  return async (c: RateLimitContext, next: () => Promise<void>): Promise<Response | void> => {
    if (c.req.method === "OPTIONS" || EXEMPT.test(c.req.path)) return next();
    const who = await clientKey(c);
    const klass = strictClass(c.req.path, c.req.method);
    // Strict first: a credential flood is refused without also spending the general budget.
    if (klass && !(await allowed(c.env.RL_STRICT, `${who}:${klass}`))) return rateLimited(klass);
    if (!(await allowed(c.env.RL_GENERAL, who))) return rateLimited("general");
    return next();
  };
}
