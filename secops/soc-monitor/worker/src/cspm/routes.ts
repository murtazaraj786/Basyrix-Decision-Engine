/** Authenticated, tenant-scoped cloud posture API. Secrets stay encrypted in D1 and never leave it. */
import { Hono } from "hono";
import { AwsApi } from "./aws";
import { AWS_CHECKS, runAwsChecks } from "./checks-aws";
import { createConnection, decryptCredentials, deleteConnection, encryptCredentials, getConnection, listConnections, listResults, resolveMissingResults, saveResult, setResultSituation, updateConnection, type Connection, type StoredResult } from "./store";
import { correlateDashboardEvent, upsertDashboardEvent, type DashboardEvent } from "../store";
import type { Env } from "../env";
import type { AuthContext } from "../../../../../services/shared/auth";

const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>();
const tenant = (c: any): string => c.get("auth").tenant_id;
const key = (env: Env): [string, boolean] => {
  if (env.CSPM_ENCRYPTION_KEY) return [env.CSPM_ENCRYPTION_KEY, false];
  if (env.JWT_SIGNING_SECRET) return [env.JWT_SIGNING_SECRET, true];
  throw new Error("CSPM encryption key is not configured");
};
function regions(value: unknown): string[] | null {
  if (value === undefined) return ["us-east-1"];
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) return null;
  const out = [...new Set(value)];
  return out.every((r) => typeof r === "string" && /^[a-z]{2}-[a-z]+-\d$/.test(r)) ? out : null;
}
const publicView = (connection: Connection) => ({ id: connection.id, name: connection.name, provider: connection.provider, account_id: connection.account_id, regions: connection.regions, endpoint: connection.endpoint, created_at: connection.created_at, updated_at: connection.updated_at });
const bad = (c: any, detail: string, status = 400) => c.json({ detail }, status);
const caught = (c: any, e: unknown) => bad(c, e instanceof Error ? e.message : "Cloud API call failed", 502);

app.get("/connections", async (c) => c.json((await listConnections(c.env.SOC_MONITOR_DB, tenant(c))).map(publicView)));
app.get("/connections/:id", async (c) => {
  const row = await getConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"));
  return row ? c.json(publicView(row)) : bad(c, "Connection not found", 404);
});
app.post("/connections", async (c) => {
  const body: any = await c.req.json().catch(() => null);
  if (!body || body.provider !== "aws" || typeof body.name !== "string" || !body.name.trim() || body.name.length > 100) return bad(c, "Provide a name and provider aws");
  const selected = regions(body.regions);
  if (!selected) return bad(c, "Select 1 to 8 valid AWS regions");
  if (typeof body.access_key_id !== "string" || typeof body.secret_access_key !== "string" || !body.access_key_id || !body.secret_access_key) return bad(c, "Provide an access key ID and secret access key");
  if (body.endpoint && (c.env.CSPM_ALLOW_FLOCI_ENDPOINT !== "1" || typeof body.endpoint !== "string" || !/^https?:\/\//.test(body.endpoint))) return bad(c, "Custom endpoint is available only for Floci labs");
  try {
    const credentials = { accessKeyId: body.access_key_id, secretAccessKey: body.secret_access_key, ...(body.session_token ? { sessionToken: String(body.session_token) } : {}) };
    const api = new AwsApi({ credentials, endpoint: body.endpoint });
    const caller = await api.query("sts", "us-east-1", "GetCallerIdentity");
    const accountId = String(caller.Account ?? "");
    if (!/^\d{12}$/.test(accountId)) return bad(c, "STS did not return a valid account ID", 502);
    const [secret, fallback] = key(c.env);
    const now = new Date().toISOString();
    const connection: Connection = { id: crypto.randomUUID(), tenant_id: tenant(c), name: body.name.trim(), provider: "aws", account_id: accountId, regions: selected, endpoint: body.endpoint ?? null, created_at: now, updated_at: now };
    await createConnection(c.env.SOC_MONITOR_DB, { ...connection, encrypted_credentials: await encryptCredentials(credentials, secret, fallback) });
    return c.json(publicView(connection), 201);
  } catch (e) { return caught(c, e); }
});
app.patch("/connections/:id", async (c) => {
  const body: any = await c.req.json().catch(() => null);
  const selected = body && regions(body.regions);
  if (!body || typeof body.name !== "string" || !body.name.trim() || body.name.length > 100 || !selected) return bad(c, "Provide a name and 1 to 8 valid AWS regions");
  return (await updateConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"), body.name.trim(), selected)) ? c.json({ ok: true }) : bad(c, "Connection not found", 404);
});
app.delete("/connections/:id", async (c) => (await deleteConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"))) ? c.json({ ok: true }) : bad(c, "Connection not found", 404));

app.post("/connections/:id/scan", async (c) => {
  const db = c.env.SOC_MONITOR_DB;
  const row = await getConnection(db, tenant(c), c.req.param("id"));
  if (!row) return bad(c, "Connection not found", 404);
  try {
    const [secret, fallback] = key(c.env);
    const api = new AwsApi({ credentials: await decryptCredentials(row.encrypted_credentials, secret, fallback), endpoint: row.endpoint ?? undefined });
    const at = new Date().toISOString();
    const outcomes = await runAwsChecks({ api, accountId: row.account_id, regions: row.regions });
    const all = outcomes.map(({ check, ...r }) => ({ ...r, check_id: check.id, title: check.title, severity: check.severity, service: check.service, cis: check.cis, remediation: check.remediation }));
    let created = 0;
    for (const r of all) {
      const stored: StoredResult = { ...r, connection_id: row.id, first_seen: at, last_seen: at, resolved: r.status === "pass", situation_id: null };
      const newlyFailed = await saveResult(db, tenant(c), row.id, stored);
      if (!newlyFailed || !["high", "critical"].includes(r.severity)) continue;
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${tenant(c)}\0${row.id}\0${r.check_id}\0${r.resource}`));
      const id = `cspm-${Array.from(new Uint8Array(digest)).slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("")}`;
      const event: DashboardEvent = { event_id: id, tenant_id: tenant(c), timestamp: at, customer_id: row.account_id, category: "posture", title: r.title, severity: r.severity, confidence: 1, source_systems: ["cspm", "aws"], status: "active", summary: `${r.resource}: ${r.detail}`, linked_records: { cloud_account: row.account_id, resource: r.resource, check: r.check_id } };
      await upsertDashboardEvent(db, event, tenant(c));
      const corr = await correlateDashboardEvent(db, event, tenant(c));
      await setResultSituation(db, tenant(c), row.id, r.check_id, r.resource, corr.situation.id);
      created++;
    }
    for (const check of AWS_CHECKS) {
      const subset = all.filter((r) => r.check_id === check.id);
      if (!subset.some((r) => r.status === "error")) await resolveMissingResults(db, tenant(c), row.id, check.id, subset.map((r) => r.resource), at);
    }
    return c.json({ connection_id: row.id, evaluated: all.filter((r) => r.status !== "error").length, errors: all.filter((r) => r.status === "error").length, new_situations: created, api_calls: api.calls, results: await listResults(db, tenant(c), row.id) });
  } catch (e) { return caught(c, e); }
});
app.get("/results", async (c) => {
  const id = c.req.query("connection_id");
  if (id && !await getConnection(c.env.SOC_MONITOR_DB, tenant(c), id)) return bad(c, "Connection not found", 404);
  return c.json(await listResults(c.env.SOC_MONITOR_DB, tenant(c), id));
});
app.get("/summary", async (c) => {
  const id = c.req.query("connection_id");
  if (id && !await getConnection(c.env.SOC_MONITOR_DB, tenant(c), id)) return bad(c, "Connection not found", 404);
  const rows = (await listResults(c.env.SOC_MONITOR_DB, tenant(c), id)).filter((r) => !r.resolved || r.status === "pass");
  const passed = rows.filter((r) => r.status === "pass").length, failed = rows.filter((r) => r.status === "fail").length, errors = rows.filter((r) => r.status === "error").length;
  return c.json({ passed, failed, errors, evaluated: passed + failed, score: passed + failed ? Math.round(100 * passed / (passed + failed)) : null });
});
export default app;
