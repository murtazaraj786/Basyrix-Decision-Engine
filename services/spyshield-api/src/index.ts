/**
 * spyshield-api -- detection backend for Basyrix Shield, Basyrix's mobile spyware scanner.
 *
 * Every route lives under /spyshield so the spyshield.basyrix.com frontend can proxy one prefix.
 *
 *   public (no account)   GET  /spyshield/health, /spyshield/public/status
 *                         POST /spyshield/public/check-link
 *   consumer / pro        GET  /spyshield/me
 *                         POST /spyshield/scans          (signed in, or X-SpyShield-Enrollment)
 *                         GET  /spyshield/scans, /spyshield/scans/:id    DELETE /spyshield/scans/:id
 *                         GET  /spyshield/alerts         POST /spyshield/alerts/:id/read
 *   enterprise            GET/POST /spyshield/enrollments  DELETE /spyshield/enrollments/:id
 *                         GET  /spyshield/godseye
 *   platform admin        GET  /spyshield/feeds  POST /spyshield/feeds/refresh  POST /spyshield/retrohunt
 *
 * Plans are explained in entitlements.ts; the short version is that detection is identical for
 * everyone and only the *detail* shown is gated.
 */
import { Hono } from "hono";
import { authenticate, requireSurfaceAccess, type AuthContext } from "../../shared/auth";
import { detect } from "./detect";
import { matchIocs } from "./detect/ioc";
import { linkHeuristics } from "./detect/links";
import { isMalwareOnly, verdictOf } from "./detect";
import { malwareStats, matchMalware, refreshMalwareFeeds } from "./malware";
import { applyPlan, ENTITLEMENTS, planFor } from "./entitlements";
import type { Env } from "./env";
import { loadIndex } from "./iocs";
import { godseye, refreshFeeds, retrohunt, scheduled } from "./ops";
import { deliverWebhook, forwardToSecops, validWebhookUrl } from "./outbound";
import {
  allow,
  createEnrollment,
  deleteScan,
  deleteSubjectData,
  enrollmentByCode,
  getScan,
  listAlerts,
  listEnrollments,
  listScans,
  markAlertRead,
  revokeEnrollment,
  saveScan,
  sha256Hex,
  type ScanRecord,
  type Scope,
} from "./store";
import type { DetectionResult, Plan } from "./types";
import { parseSubmission } from "./validate";

type Vars = { auth: AuthContext; plan: Plan };
const app = new Hono<{ Bindings: Env; Variables: Vars }>();

const MAX_BODY_BYTES = 4 * 1024 * 1024;
const SCANS_PER_HOUR = 30;
const LINK_CHECKS_PER_HOUR = 60;

const isAdmin = (auth: AuthContext) => auth.kind !== "oauth" && auth.roles.includes("admin");

/**
 * What an OAuth token (the Basyrix Shield ChatGPT plugin, services/shield-mcp) may do here: the
 * calls the plugin makes, and nothing else. Fleet enrollments, webhooks, God's Eye and the admin
 * routes stay with a signed-in user or an API key even when the account itself could use them --
 * a third-party grant gets the least it needs, not everything the user has.
 */
const OAUTH_ROUTES: { method: string; path: RegExp }[] = [
  { method: "GET", path: /^\/spyshield\/me$/ },
  { method: "POST", path: /^\/spyshield\/scans$/ },
  { method: "GET", path: /^\/spyshield\/scans$/ },
  { method: "GET", path: /^\/spyshield\/scans\/[^/]+$/ },
];

/** OAuth tokens are minted for one resource. Only the ones issued for our own plugin count here. */
function oauthAudienceAllowed(env: Env, auth: AuthContext): boolean {
  const allowed = (env.OAUTH_AUDIENCES ?? "https://spyshield.basyrix.com/mcp").split(",").map((a) => a.trim());
  return Boolean(auth.audience && allowed.includes(auth.audience));
}

/** Consumers see their own scans; an enterprise sees its fleet. Platform admins are scoped to
 * their own tenant here too -- the operator's cross-tenant window is God's Eye, which is
 * aggregate-only. Browsing individual members of the public's scan results is not a feature. */
function scopeFor(auth: AuthContext, plan: Plan): Scope {
  return plan === "enterprise" ? { tenant_id: auth.tenant_id, subject: null } : { tenant_id: auth.tenant_id, subject: auth.subject };
}

function view(scan: ScanRecord, plan: Plan) {
  return {
    id: scan.id,
    created_at: scan.created_at,
    platform: scan.platform,
    source: scan.source,
    device: scan.device,
    retro_at: scan.retro_at,
    ...applyPlan(scan.result, plan),
  };
}

function country(c: { req: { raw: Request } }): string | null {
  const cf = (c.req.raw as Request & { cf?: { country?: string } }).cf;
  return typeof cf?.country === "string" ? cf.country : null;
}

async function clientKey(c: { req: { header(n: string): string | undefined }; env: Env }): Promise<string> {
  // Salted so the rate-limit table never holds a usable IP address.
  return sha256Hex(`${c.env.JWT_SIGNING_SECRET ?? "spyshield"}:${c.req.header("cf-connecting-ip") ?? "unknown"}`);
}

// The basyrix.com home page runs a live link checker and shows live indicator counts. Only the
// anonymous public routes are opened to it, only for these origins, and never with credentials --
// so a cross-site page can't ride a Basyrix Shield session.
const PUBLIC_ORIGINS = new Set(["https://basyrix.com", "https://www.basyrix.com"]);
app.use("/spyshield/public/*", async (c, next) => {
  const origin = c.req.header("origin");
  const allowed = origin && PUBLIC_ORIGINS.has(origin) ? origin : null;
  if (c.req.method === "OPTIONS") {
    if (!allowed) return c.body(null, 403);
    return c.body(null, 204, {
      "access-control-allow-origin": allowed,
      "access-control-allow-methods": "GET, POST",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "86400",
      vary: "Origin",
    });
  }
  await next();
  if (allowed) {
    c.res.headers.set("access-control-allow-origin", allowed);
    c.res.headers.append("vary", "Origin");
  }
});

app.get("/spyshield/health", (c) => c.json({ service: "spyshield-api", status: "ok" }));

app.get("/spyshield/public/status", async (c) => {
  const index = await loadIndex(c.env.SPYSHIELD_DB);
  const malware = await malwareStats(c.env.SPYSHIELD_DB);
  return c.json({ indicators: index.total, malware_indicators: malware.total, malware_sources: malware.sources, feeds: index.feedSummary(), plans: ENTITLEMENTS });
});

const URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"')]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:\/[^\s<>"')]*)?/gi;

app.post("/spyshield/public/check-link", async (c) => {
  if (!(await allow(c.env.SPYSHIELD_DB, `link:${await clientKey(c)}`, LINK_CHECKS_PER_HOUR, 3600))) {
    return c.json({ detail: "too many checks, try again later" }, 429);
  }
  const body = (await c.req.json().catch(() => ({}))) as { url?: unknown; text?: unknown };
  const text = [body.url, body.text].filter((x): x is string => typeof x === "string").join(" ").slice(0, 10_000);
  const urls = [...new Set(text.match(URL_RE) ?? [])].slice(0, 50);
  if (!urls.length) return c.json({ detail: "no link found in the text" }, 400);

  // Signed-in Pro users get full detail here too; everyone else gets the free view.
  let plan: Plan = "free";
  if (c.req.header("cookie") || c.req.header("authorization") || c.req.header("x-api-key")) {
    const auth = await authenticate(c);
    if (!(auth instanceof Response) && auth.kind !== "guest" && (auth.kind !== "oauth" || oauthAudienceAllowed(c.env, auth))) plan = planFor(auth.roles);
  }
  const index = await loadIndex(c.env.SPYSHIELD_DB);
  const known = [...matchIocs(index, { urls }, "ios"), ...(await matchMalware(c.env.SPYSHIELD_DB, { urls }, "ios"))];
  const matched = new Set(known.flatMap((f) => f.evidence.map((e) => e.value)));
  const findings = [...known, ...linkHeuristics(urls).filter((f) => !f.evidence.some((e) => matched.has(e.value)))];
  const verdict = verdictOf(findings);
  const result: DetectionResult = {
    verdict,
    score: 0,
    findings,
    summary:
      verdict === "compromised"
        ? isMalwareOnly(findings)
          ? "This link is known to spread or control malware. Do not open it."
          : "This link belongs to known spyware infrastructure. Do not open it."
        : verdict === "suspicious"
          ? "This link has warning signs. Don't open it on your phone."
          : "This link isn't on any known spyware or malware list.",
    feeds_version: index.version,
    indicators_checked: index.total,
  };
  return c.json({ urls, ...applyPlan(result, plan) });
});

// Fleet devices submit with an enrollment code instead of a user session.
app.post("/spyshield/scans", async (c, next) => {
  const code = c.req.header("x-spyshield-enrollment");
  if (!code) return next();
  if (Number(c.req.header("content-length") ?? 0) > MAX_BODY_BYTES) return c.json({ detail: "scan too large" }, 413);
  const enrollment = await enrollmentByCode(c.env.SPYSHIELD_DB, code);
  if (!enrollment) return c.json({ detail: "unknown or revoked enrollment code" }, 401);
  if (!(await allow(c.env.SPYSHIELD_DB, `scan:enr:${enrollment.id}`, SCANS_PER_HOUR, 3600))) return c.json({ detail: "too many scans, try again later" }, 429);
  const submission = parseSubmission(await c.req.json().catch(() => null));
  if (typeof submission === "string") return c.json({ detail: submission }, 400);
  if (!submission.device?.label) submission.device = { ...submission.device, label: enrollment.label };

  const result = detect(submission, await loadIndex(c.env.SPYSHIELD_DB), await matchMalware(c.env.SPYSHIELD_DB, submission.artifacts, submission.platform));
  const scan = await saveScan(c.env.SPYSHIELD_DB, {
    tenant_id: enrollment.tenant_id,
    subject: `enrollment:${enrollment.id}`,
    submission,
    result,
    country: country(c),
    enrollment_id: enrollment.id,
  });
  if (scan.verdict === "compromised" || scan.verdict === "suspicious") {
    const work: Promise<unknown>[] = [];
    if (enrollment.forward_secops) work.push(forwardToSecops(c.env, scan));
    if (enrollment.webhook_url && enrollment.webhook_secret) {
      work.push(deliverWebhook(enrollment.webhook_url, enrollment.webhook_secret, { type: "spyshield.scan", scan: view(scan, "enterprise") }));
    }
    try {
      c.executionCtx.waitUntil(Promise.allSettled(work));
    } catch {
      await Promise.allSettled(work); // no execution context (tests)
    }
  }
  return c.json(view(scan, "enterprise"));
});

// Everything below needs an account with the spyshield surface.
app.use("/spyshield/*", async (c, next) => {
  if (c.req.method === "OPTIONS") return next();
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind === "oauth") {
    if (!oauthAudienceAllowed(c.env, auth)) return c.json({ detail: "token was not issued for Basyrix Shield" }, 401);
    if (!OAUTH_ROUTES.some((r) => r.method === c.req.method && r.path.test(c.req.path))) {
      return c.json({ detail: "not available to connected apps -- sign in to Basyrix Shield directly" }, 403);
    }
  }
  const denied = requireSurfaceAccess(c, auth, "spyshield", c.req.method === "GET" ? "read" : "write");
  if (denied) return denied;
  c.set("auth", auth);
  c.set("plan", planFor(auth.roles));
  await next();
});

app.get("/spyshield/me", (c) => {
  const auth = c.get("auth");
  const plan = c.get("plan");
  return c.json({ subject: auth.subject, tenant_id: auth.tenant_id, roles: auth.roles, plan, entitlements: ENTITLEMENTS[plan], admin: isAdmin(auth) });
});

app.post("/spyshield/scans", async (c) => {
  const auth = c.get("auth");
  const plan = c.get("plan");
  if (Number(c.req.header("content-length") ?? 0) > MAX_BODY_BYTES) return c.json({ detail: "scan too large" }, 413);
  if (!(await allow(c.env.SPYSHIELD_DB, `scan:${auth.subject}`, SCANS_PER_HOUR, 3600))) return c.json({ detail: "too many scans, try again later" }, 429);
  const submission = parseSubmission(await c.req.json().catch(() => null));
  if (typeof submission === "string") return c.json({ detail: submission }, 400);

  const result = detect(submission, await loadIndex(c.env.SPYSHIELD_DB), await matchMalware(c.env.SPYSHIELD_DB, submission.artifacts, submission.platform));
  const scan = await saveScan(c.env.SPYSHIELD_DB, { tenant_id: auth.tenant_id, subject: auth.subject, submission, result, country: country(c), enrollment_id: null });
  if (plan === "enterprise" && (scan.verdict === "compromised" || scan.verdict === "suspicious")) {
    try {
      c.executionCtx.waitUntil(forwardToSecops(c.env, scan));
    } catch {
      await forwardToSecops(c.env, scan);
    }
  }
  return c.json(view(scan, plan));
});

app.get("/spyshield/scans", async (c) => {
  const auth = c.get("auth");
  const plan = c.get("plan");
  const limit = ENTITLEMENTS[plan].history_limit ?? 200;
  const scans = await listScans(c.env.SPYSHIELD_DB, scopeFor(auth, plan), limit);
  return c.json(
    scans.map((s) => ({
      id: s.id,
      created_at: s.created_at,
      platform: s.platform,
      source: s.source,
      device: s.device,
      verdict: s.verdict,
      score: s.score,
      // Family names are part of what Pro pays for; free history shows Pegasus only.
      families: plan === "free" ? s.families.filter((f) => f === "Pegasus") : s.families,
      retro_at: s.retro_at,
    }))
  );
});

app.get("/spyshield/scans/:id", async (c) => {
  const plan = c.get("plan");
  const scan = await getScan(c.env.SPYSHIELD_DB, c.req.param("id"), scopeFor(c.get("auth"), plan));
  return scan ? c.json(view(scan, plan)) : c.json({ detail: "scan not found" }, 404);
});

app.delete("/spyshield/scans/:id", async (c) => {
  const deleted = await deleteScan(c.env.SPYSHIELD_DB, c.req.param("id"), scopeFor(c.get("auth"), c.get("plan")));
  return deleted ? c.json({ deleted: true }) : c.json({ detail: "scan not found" }, 404);
});

// Deletes all of the caller's Basyrix Shield data. The web and Android apps call this, then auth-api's
// POST /auth/account/delete, so nothing is left behind when someone deletes their account.
app.post("/spyshield/account/delete", async (c) => {
  const auth = c.get("auth");
  if (auth.kind !== "session") return c.json({ detail: "sign in to delete your data" }, 401);
  return c.json({ deleted: await deleteSubjectData(c.env.SPYSHIELD_DB, auth.subject) });
});

app.get("/spyshield/alerts", async (c) => c.json(await listAlerts(c.env.SPYSHIELD_DB, scopeFor(c.get("auth"), c.get("plan")))));

app.post("/spyshield/alerts/:id/read", async (c) => {
  const ok = await markAlertRead(c.env.SPYSHIELD_DB, c.req.param("id"), scopeFor(c.get("auth"), c.get("plan")));
  return ok ? c.json({ read: true }) : c.json({ detail: "alert not found" }, 404);
});

// ---- enterprise ----------------------------------------------------------------------------------

const requireEnterprise = (plan: Plan) => plan === "enterprise";

app.get("/spyshield/enrollments", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  return c.json(await listEnrollments(c.env.SPYSHIELD_DB, c.get("auth").tenant_id));
});

app.post("/spyshield/enrollments", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  const body = (await c.req.json().catch(() => ({}))) as { label?: unknown; webhook_url?: unknown; forward_secops?: unknown };
  if (typeof body.label !== "string" || !body.label.trim() || body.label.length > 128) return c.json({ detail: "label is required (max 128 chars)" }, 400);
  let webhook: string | null = null;
  if (body.webhook_url !== undefined && body.webhook_url !== null && body.webhook_url !== "") {
    webhook = validWebhookUrl(body.webhook_url);
    if (!webhook) return c.json({ detail: "webhook_url must be a public https URL" }, 400);
  }
  const auth = c.get("auth");
  const created = await createEnrollment(c.env.SPYSHIELD_DB, {
    tenant_id: auth.tenant_id,
    label: body.label.trim(),
    webhook_url: webhook,
    forward_secops: body.forward_secops !== false,
    created_by: auth.subject,
  });
  return c.json(created, 201);
});

app.delete("/spyshield/enrollments/:id", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  const ok = await revokeEnrollment(c.env.SPYSHIELD_DB, c.req.param("id"), c.get("auth").tenant_id);
  return ok ? c.json({ revoked: true }) : c.json({ detail: "enrollment not found" }, 404);
});

app.get("/spyshield/godseye", async (c) => {
  const auth = c.get("auth");
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "God's Eye is part of Basyrix Shield for business" }, 403);
  const days = Math.min(365, Math.max(1, Number(c.req.query("days") ?? 30) || 30));
  // Platform admins see the global, aggregate-only picture; a business sees its own fleet.
  return c.json(await godseye(c.env, isAdmin(auth) && c.req.query("scope") !== "tenant" ? null : auth.tenant_id, days));
});

// ---- platform admin ------------------------------------------------------------------------------

app.get("/spyshield/feeds", async (c) => {
  if (!isAdmin(c.get("auth"))) return c.json({ detail: "admin only" }, 403);
  const index = await loadIndex(c.env.SPYSHIELD_DB);
  return c.json({ version: index.version, indicators: index.total, feeds: index.feedSummary() });
});

app.post("/spyshield/feeds/refresh", async (c) => {
  if (!isAdmin(c.get("auth"))) return c.json({ detail: "admin only" }, 403);
  const only = c.req.query("feed") || undefined;
  if (only === "malware") return c.json(await refreshMalwareFeeds(c.env));
  return c.json(await refreshFeeds(c.env, fetch, only));
});

app.post("/spyshield/retrohunt", async (c) => {
  if (!isAdmin(c.get("auth"))) return c.json({ detail: "admin only" }, 403);
  return c.json(await retrohunt(c.env));
});

export { app };
export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(scheduled(env));
  },
};
