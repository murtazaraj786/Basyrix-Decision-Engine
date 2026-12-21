import { FamilyLocationLeases, LEASE_SQL, STAGING_LEASE_SQL } from "./family-location-lease.ts";

export type PilotSession = Readonly<{ subject: string; sessionKey: string }>;
type Dependencies = {
  db: D1Database;
  enabled?: boolean;
  enforceStoredLogin?: boolean;
  // Production MUST verify an active personal session on every request, using a
  // revocable server-derived session identifier. A JWT, cookie or subject is not an ID.
  verifyPersonalSession: (request: Request) => Promise<PilotSession | null>;
  // Production MUST use the existing trusted mutation/CSRF guard.
  allowMutation: (request: Request) => Promise<boolean>;
};
const prefix = /^\/spyshield\/family\/pilot\/circles\/([\w-]{1,128})\/leases(?:\/([\da-f-]{36})(\/fix)?)?$/;
const snapshotPath = /^\/spyshield\/family\/pilot\/circles\/([\w-]{1,128})\/fixes$/;
const reply = (status: number, data: unknown) => Response.json(data, {
  status, headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
});
const missing = () => reply(404, { error: "not_found" });
const finite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

async function readBody(r: Request): Promise<Record<string, unknown> | null> {
  if (r.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json" || !r.body) return null;
  const reader = r.body.getReader();
  try {
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > 2048) { void reader.cancel().catch(() => {}); return null; }
      chunks.push(chunk.value);
    }
    const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
    const data: unknown = JSON.parse(chunks.map(c => decoder.decode(c, { stream: true })).join("") + decoder.decode());
    return data && typeof data === "object" && !Array.isArray(data) ? data as Record<string, unknown> : null;
  } catch { return null; }
  finally { reader.releaseLock(); }
}

// Called only after staging checks; there are no env defaults or production client callers.
// The synthetic test path may inject a standalone DB without auth tables.
export async function handleFamilyAdultPilot(request: Request, deps: Dependencies): Promise<Response> {
  const path = new URL(request.url).pathname;
  const match = prefix.exec(path);
  const snapshot = snapshotPath.exec(path);
  if (deps.enabled !== true || (!match && !snapshot)) return missing();
  const [, circle, lease, fix] = match ?? snapshot!;
  const method = request.method;
  const start = !!match && !lease && method === "POST";
  const read = (!!fix || !!snapshot) && method === "GET";
  const write = !!fix && method === "PUT";
  const stop = !!lease && !fix && method === "DELETE";
  if (!start && !read && !write && !stop) return missing();
  try {
    const actor = await deps.verifyPersonalSession(request);
    if (!actor?.subject || !actor.sessionKey) return reply(401, { error: "personal_session_required" });
    if (!read && !await deps.allowMutation(request)) return reply(403, { error: "mutation_not_authorized" });
    const sql = deps.enforceStoredLogin ? STAGING_LEASE_SQL : LEASE_SQL;
    if (deps.enforceStoredLogin) await deps.db.prepare(sql.purge).bind(Date.now()).run();
    if (start) {
      const body = await readBody(request);
      if (body?.adultSelfAttested !== true || body.consent !== true ||
          !finite(body.durationSeconds) || !Number.isInteger(body.durationSeconds) ||
          body.durationSeconds < 1 || body.durationSeconds > 300) return reply(400, { error: "invalid_consent_or_duration" });
      const result = await new FamilyLocationLeases(deps.db, sql).start(actor, circle, true, body.durationSeconds * 1000);
      return result ? reply(201, { leaseId: result.id, expiresAtMs: result.expiresMs }) : missing();
    }
    if (snapshot && read) {
      const parameters = [circle, actor.subject, Date.now(), ...(deps.enforceStoredLogin ? [actor.sessionKey] : [])];
      const { results } = await deps.db.prepare(sql.snapshot)
        .bind(...parameters).all<{ memberId: string | null }>();
      if (results.length === 0) return missing();
      return reply(200, { fixes: results.filter(row => row.memberId !== null) });
    }
    if (!lease) return missing();
    if (write) {
      const body = await readBody(request);
      if (!body || !finite(body.lat) || !finite(body.lon) || !finite(body.accuracyMeters) ||
          !finite(body.capturedAtMs) || !Number.isSafeInteger(body.capturedAtMs)) return reply(400, { error: "invalid_fix" });
      const result = await deps.db.prepare(sql.writeFix).bind(
        lease, circle, actor.subject, actor.sessionKey, Date.now(),
        body.lat, body.lon, body.accuracyMeters, body.capturedAtMs).run();
      return result.meta.changes === 1 ? reply(200, { accepted: true }) : missing();
    }
    if (read) {
      const result = await deps.db.prepare(sql.readFix).bind(lease, circle, actor.subject, Date.now(),
        ...(deps.enforceStoredLogin ? [actor.sessionKey] : [])).first();
      return result ? reply(200, result) : missing();
    }
    const result = await deps.db.prepare(sql.stopFix).bind(lease, circle, actor.subject, actor.sessionKey).run();
    return result.meta.changes === 1 ? reply(200, { stopped: true }) : missing();
  } catch {
    return reply(503, { error: "pilot_unavailable" });
  }
}
