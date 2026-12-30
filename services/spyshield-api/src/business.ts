/**
 * Basyrix Shield for Business: fleet enrollment, enrolled-device scan submission, webhooks, SecOps
 * forwarding and God's Eye. Everything here is gated by the enterprise plan (entitlements.ts).
 *
 * The routes live in this module so they can be served by either Worker. spyshield-api mounts them
 * today; services/spyshield-business-api mounts the same routes and is the Worker to route
 * /spyshield/enrollments and /spyshield/godseye to once its secrets are in place (docs/shield-split.md).
 */
import { Hono } from "hono";
import { detect } from "./detect";
import { loadIndex } from "./iocs";
import { matchMalware } from "./malware";
import { godseye } from "./ops";
import { checkSecopsLink, sendToSecops, sendWebhook, validWebhookUrl, type Delivery } from "./outbound";
import { allow, createEnrollment, enrollmentByCode, enrollmentById, listEnrollments, recordDelivery, revokeEnrollment, saveScan } from "./store";
import type { Env } from "./env";
import type { Plan } from "./types";
import { parseSubmission } from "./validate";
import { country, isAdmin, MAX_BODY_BYTES, SCANS_PER_HOUR, view, type Vars } from "./shared";

type App = { Bindings: Env; Variables: Vars };

/** Registered before account auth: a device authenticates with its enrollment code instead. */
export const fleetScan = new Hono<App>();
/** Registered after account auth. */
export const business = new Hono<App>();

// Fleet devices submit with an enrollment code instead of a user session.
fleetScan.post("/spyshield/scans", async (c, next) => {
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
    // Each destination's outcome is recorded, so a broken link shows up in the fleet view.
    const db = c.env.SPYSHIELD_DB;
    const work: Promise<unknown>[] = [];
    if (enrollment.forward_secops) work.push(sendToSecops(c.env, scan).then((d) => recordDelivery(db, enrollment.id, "secops", d, "scan")));
    if (enrollment.webhook_url && enrollment.webhook_secret) {
      work.push(sendWebhook(enrollment.webhook_url, enrollment.webhook_secret, { type: "spyshield.scan", scan: view(scan, "enterprise") }).then((d) => recordDelivery(db, enrollment.id, "webhook", d, "scan")));
    }
    try {
      c.executionCtx.waitUntil(Promise.allSettled(work));
    } catch {
      await Promise.allSettled(work); // no execution context (tests)
    }
  }
  return c.json(view(scan, "enterprise"));
});


// ---- enterprise ----------------------------------------------------------------------------------

const requireEnterprise = (plan: Plan) => plan === "enterprise";

business.get("/spyshield/enrollments", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  return c.json(await listEnrollments(c.env.SPYSHIELD_DB, c.get("auth").tenant_id));
});

business.post("/spyshield/enrollments", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  const body = (await c.req.json().catch(() => ({}))) as { label?: unknown; webhook_url?: unknown; forward_secops?: unknown } | null;
  if (body === null) return c.json({ detail: "the request body must be a JSON object" }, 400); // `null` parses; the Rust twin answers it the same way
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

business.delete("/spyshield/enrollments/:id", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  const ok = await revokeEnrollment(c.env.SPYSHIELD_DB, c.req.param("id"), c.get("auth").tenant_id);
  return ok ? c.json({ revoked: true }) : c.json({ detail: "enrollment not found" }, 404);
});

/** Fleet admins can test an enrollment's destinations on demand. SecOps gets a link check that
 * writes nothing (no fake alert in the queue); the webhook gets a signed spyshield.test event.
 * Both results are recorded like real deliveries. */
export const TESTS_PER_HOUR = 6;
business.post("/spyshield/enrollments/:id/test", async (c) => {
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "fleet enrollment is part of Basyrix Shield for business" }, 403);
  const tenant = c.get("auth").tenant_id;
  const enr = await enrollmentById(c.env.SPYSHIELD_DB, c.req.param("id"));
  if (!enr || enr.tenant_id !== tenant || enr.revoked_at) return c.json({ detail: "enrollment not found" }, 404);
  if (!enr.forward_secops && !enr.webhook_url) return c.json({ detail: "this enrollment sends detections nowhere; nothing to test" }, 400);
  if (!(await allow(c.env.SPYSHIELD_DB, `test:enr:${enr.id}`, TESTS_PER_HOUR, 3600))) return c.json({ detail: "too many tests for this enrollment, try again within the hour" }, 429);
  const results: { secops?: Delivery; webhook?: Delivery } = {};
  if (enr.forward_secops) {
    results.secops = await checkSecopsLink(c.env);
    await recordDelivery(c.env.SPYSHIELD_DB, enr.id, "secops", results.secops, "test");
  }
  if (enr.webhook_url && enr.webhook_secret) {
    results.webhook = await sendWebhook(enr.webhook_url, enr.webhook_secret, {
      type: "spyshield.test",
      enrollment: { id: enr.id, label: enr.label },
      sent_at: new Date().toISOString(),
      note: "Test delivery from Basyrix Shield for Business. Not a detection.",
    });
    await recordDelivery(c.env.SPYSHIELD_DB, enr.id, "webhook", results.webhook, "test");
  }
  return c.json(results);
});

business.get("/spyshield/godseye", async (c) => {
  const auth = c.get("auth");
  if (!requireEnterprise(c.get("plan"))) return c.json({ detail: "God's Eye is part of Basyrix Shield for business" }, 403);
  const days = Math.min(365, Math.max(1, Number(c.req.query("days") ?? 30) || 30));
  // Platform admins see the global, aggregate-only picture; a business sees its own fleet.
  return c.json(await godseye(c.env, isAdmin(auth) && c.req.query("scope") !== "tenant" ? null : auth.tenant_id, days));
});

