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
 *   family (session only) /spyshield/family/*   circles, consent, location sharing, places, SOS, events
 *   enterprise            GET/POST /spyshield/enrollments  DELETE /spyshield/enrollments/:id
 *                         GET  /spyshield/godseye
 *   platform admin        GET  /spyshield/feeds  POST /spyshield/feeds/refresh  POST /spyshield/retrohunt
 *
 * Plans are explained in entitlements.ts; the short version is that detection is identical for
 * everyone and only the *detail* shown is gated.
 */
import { Hono } from "hono";
import { detect } from "./detect";
import { matchIocs } from "./detect/ioc";
import { linkHeuristics } from "./detect/links";
import { isMalwareOnly, verdictOf } from "./detect";
import { malwareStats, matchMalware, refreshMalwareFeeds } from "./malware";
import { applyPlan, ENTITLEMENTS, planFor } from "./entitlements";
import { authenticate } from "../../shared/auth";
import { business, fleetScan } from "./business";
import { deleteFamilyData, family, protectionAlert } from "./family";
import type { Env } from "./env";
import { loadIndex } from "./iocs";
import { refreshFeeds, retrohunt, scheduled } from "./ops";
import { forwardToSecops } from "./outbound";
import { accountAuth, country, isAdmin, MAX_BODY_BYTES, SCANS_PER_HOUR, scopeFor, view, type Vars } from "./shared";
import {
  allow,
  createEnrollment,
  deleteOwnedScans,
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
import { rateLimit } from "../../shared/rate-limit";
import { inputGuard } from "../../shared/validate";

const app = new Hono<{ Bindings: Env; Variables: Vars }>();
app.use("*", rateLimit());
app.use("*", inputGuard({ maxBytes: 4 * 1024 * 1024, limits: [[/^\/spyshield\/scans\/delete$/, 32_000]], lenientPaths: [/^\/spyshield\/(scans|public\/check-link|family)/], deferToHandler: true }));

const LINK_CHECKS_PER_HOUR = 60;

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
  const body = (await c.req.json().catch(() => ({}))) as { url?: unknown; text?: unknown } | null;
  if (body === null) return c.json({ detail: "the request body must be a JSON object" }, 400); // `null` parses; the Rust twin answers it the same way
  const text = [body.url, body.text].filter((x): x is string => typeof x === "string").join(" ").slice(0, 10_000);
  const urls = [...new Set(text.match(URL_RE) ?? [])].slice(0, 50);
  if (!urls.length) return c.json({ detail: "no link found in the text" }, 400);

  // Signed-in Pro users get full detail here too; everyone else gets the free view.
  let plan: Plan = "free";
  if (c.req.header("cookie") || c.req.header("authorization") || c.req.header("x-api-key")) {
    const auth = await authenticate(c);
    if (!(auth instanceof Response) && auth.kind !== "guest") plan = planFor(auth.roles);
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

// Fleet devices submit with an enrollment code instead of a user session (business.ts).
app.route("/", fleetScan);

// Everything below needs an account with the spyshield surface.
app.use("/spyshield/*", accountAuth);

// Family Shield (consent-based location sharing and safety). Session-only, see family.ts.
app.route("/spyshield/family", family);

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
  // Family Shield: only for members who opted in to sharing device protection, and only a generic
  // "needs attention" -- see protectionAlert in family.ts.
  await protectionAlert(c.env.SPYSHIELD_DB, auth.subject, scan.verdict);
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
      deletable: auth.kind === "session" && s.tenant_id === auth.tenant_id && s.subject === auth.subject && s.enrollment_id === null,
    }))
  );
});

app.get("/spyshield/scans/:id", async (c) => {
  const plan = c.get("plan");
  const scan = await getScan(c.env.SPYSHIELD_DB, c.req.param("id"), scopeFor(c.get("auth"), plan));
  return scan ? c.json(view(scan, plan)) : c.json({ detail: "scan not found" }, 404);
});

// Strict personal cookie session and same-origin browser mutation; never trust the read scope.
const validScanId = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const historyOrigin = "https://spyshield.basyrix.com";
function scanDeletionDenied(c: { get(k: "auth"): { kind: string }; req: { header(n: string): string | undefined } }) {
  const h = (n: string) => c.req.header(n);
  if (c.get("auth").kind !== "session" || !h("cookie") || h("authorization") !== undefined || h("x-api-key") !== undefined || h("x-spyshield-enrollment") !== undefined) return 401;
  if (h("origin") !== historyOrigin || (h("sec-fetch-site") !== undefined && h("sec-fetch-site") !== "same-origin")) return 403;
  return 0;
}
// Cap actual streamed bytes before UTF-8 decoding or parsing, regardless of Content-Length.
async function boundedDeletionBody(request: Request): Promise<{ tooLarge: boolean; body: any }> {
  if (!request.body) return { tooLarge: false, body: null };
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let size = 0, text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 32000) { void reader.cancel().catch(() => {}); return { tooLarge: true, body: null }; }
      text += decoder.decode(value, { stream: true });
    }
    return { tooLarge: false, body: JSON.parse(text + decoder.decode()) };
  } catch {
    void reader.cancel().catch(() => {});
    return { tooLarge: false, body: null };
  } finally { reader.releaseLock(); }
}
app.post("/spyshield/scans/delete", async (c) => {
  const denied = scanDeletionDenied(c);
  if (denied) return c.json({ detail: "personal Shield session and same-origin request required" }, denied as 401 | 403);
  const auth = c.get("auth");
  if (Number(c.req.header("content-length") ?? 0) > 32000) return c.json({ detail: "too many scans" }, 413);
  const { tooLarge, body } = await boundedDeletionBody(c.req.raw);
  if (tooLarge) return c.json({ detail: "too many scans" }, 413);
  if (!body || typeof body !== "object" || Array.isArray(body)) return c.json({ detail: "invalid selection" }, 400);
  const all = body.confirm === true && body.all === true && Object.keys(body).length === 2;
  const ids = body.confirm === true && Object.keys(body).length === 2 && Array.isArray(body.ids) &&
    body.ids.length >= 1 && body.ids.length <= 200 && body.ids.every(validScanId) && new Set(body.ids).size === body.ids.length ? body.ids as string[] : null;
  if (!all && !ids) return c.json({ detail: "invalid selection" }, 400);
  const deleted = await deleteOwnedScans(c.env.SPYSHIELD_DB, auth.tenant_id, auth.subject, all ? null : ids);
  if (ids && !all && deleted !== ids.length) return c.json({ detail: "selection unavailable; refresh history" }, 404);
  return c.json({ deleted });
});
app.delete("/spyshield/scans/:id", async (c) => {
  const denied = scanDeletionDenied(c);
  if (denied) return c.json({ detail: "personal Shield session and same-origin request required" }, denied as 401 | 403);
  const id = c.req.param("id");
  const auth = c.get("auth");
  if (!validScanId(id)) return c.json({ detail: "scan not found" }, 404);
  const deleted = await deleteOwnedScans(c.env.SPYSHIELD_DB, auth.tenant_id, auth.subject, [id]);
  return deleted === 1 ? c.json({ deleted: true }) : c.json({ detail: "scan not found" }, 404);
});

// Deletes all of the caller's Basyrix Shield data. The web and Android apps call this, then auth-api's
// POST /auth/account/delete, so nothing is left behind when someone deletes their account.
app.post("/spyshield/account/delete", async (c) => {
  const auth = c.get("auth");
  if (auth.kind !== "session") return c.json({ detail: "sign in to delete your data" }, 401);
  return c.json({ deleted: { ...(await deleteSubjectData(c.env.SPYSHIELD_DB, auth.subject)), ...(await deleteFamilyData(c.env.SPYSHIELD_DB, auth.subject)) } });
});

app.get("/spyshield/alerts", async (c) => c.json(await listAlerts(c.env.SPYSHIELD_DB, scopeFor(c.get("auth"), c.get("plan")))));

app.post("/spyshield/alerts/:id/read", async (c) => {
  const ok = await markAlertRead(c.env.SPYSHIELD_DB, c.req.param("id"), scopeFor(c.get("auth"), c.get("plan")));
  return ok ? c.json({ read: true }) : c.json({ detail: "alert not found" }, 404);
});

// ---- enterprise (business.ts) ---------------------------------------------------------------------

app.route("/", business);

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
