/** Authenticated, tenant-scoped cloud posture API. Secrets stay encrypted in D1 and never leave it. */
import { Hono } from "hono";
import { AwsApi, type AwsCredentials } from "./aws";
import { AWS_CHECKS, runAwsChecks } from "./checks-aws";
import { GcpApi, type GcpCredentials } from "./gcp";
import { GCP_CHECKS, runGcpChecks } from "./checks-gcp";
import { AzureApi, type AzureCredentials } from "./azure";
import { AZURE_CHECKS, runAzureChecks } from "./checks-azure";
import { OciApi, type OciCredentials } from "./oci";
import { OCI_CHECKS, runOciChecks } from "./checks-oci";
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
function regions(value: unknown, provider: Connection["provider"]): string[] | null {
  if (value === undefined) return [{ aws: "us-east-1", gcp: "us-central1", azure: "eastus", oci: "us-ashburn-1" }[provider]];
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) return null;
  const out = [...new Set(value)];
  return out.every((r) => typeof r === "string" && /^[a-z][a-z0-9-]{2,30}$/.test(r)) ? out : null;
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
  if (!body || !["aws", "gcp", "azure", "oci"].includes(body.provider) || typeof body.name !== "string" || !body.name.trim() || body.name.length > 100) return bad(c, "Provide a name and cloud provider");
  const provider = body.provider as Connection["provider"];
  const selected = regions(body.regions, provider);
  if (!selected) return bad(c, "Select 1 to 8 valid regions");
  if (body.endpoint && (c.env.CSPM_ALLOW_FLOCI_ENDPOINT !== "1" || typeof body.endpoint !== "string" || !/^https?:\/\//.test(body.endpoint))) return bad(c, "Custom endpoint is available only for Floci labs");
  try {
    let credentials: AwsCredentials | GcpCredentials | AzureCredentials | OciCredentials;
    let accountId: string;
    if (provider === "aws") {
      if (typeof body.access_key_id !== "string" || typeof body.secret_access_key !== "string" || !body.access_key_id || !body.secret_access_key) return bad(c, "Provide an AWS access key ID and secret access key");
      credentials = { accessKeyId: body.access_key_id, secretAccessKey: body.secret_access_key, ...(body.session_token ? { sessionToken: String(body.session_token) } : {}) };
      const caller = await new AwsApi({ credentials, endpoint: body.endpoint }).query("sts", "us-east-1", "GetCallerIdentity");
      accountId = String(caller.Account ?? "");
      if (!/^\d{12}$/.test(accountId)) return bad(c, "STS did not return a valid account ID", 502);
    } else if (provider === "gcp") {
      const parsed = typeof body.service_account_json === "string" ? JSON.parse(body.service_account_json) : body.service_account_json;
      if (!parsed || typeof parsed.project_id !== "string" || typeof parsed.client_email !== "string" || typeof parsed.private_key !== "string") return bad(c, "Provide a GCP service-account JSON key");
      credentials = { project_id: parsed.project_id, client_email: parsed.client_email, private_key: parsed.private_key, token_uri: parsed.token_uri };
      accountId = parsed.project_id;
      await new GcpApi(credentials, body.endpoint).projectIam();
    } else if (provider === "azure") {
      if (![body.tenant_id, body.client_id, body.client_secret, body.subscription_id].every((v) => typeof v === "string" && v)) return bad(c, "Provide Azure tenant, client, secret and subscription IDs");
      credentials = { tenant_id: body.tenant_id, client_id: body.client_id, client_secret: body.client_secret, subscription_id: body.subscription_id };
      accountId = body.subscription_id;
      await new AzureApi(credentials, body.endpoint).resourceGroups();
    } else {
      if (![body.tenancy_ocid, body.user_ocid, body.fingerprint, body.private_key].every((v) => typeof v === "string" && v)) return bad(c, "Provide OCI tenancy, user, fingerprint and API signing key");
      credentials = { tenancy_ocid: body.tenancy_ocid, user_ocid: body.user_ocid, fingerprint: body.fingerprint, private_key: body.private_key, region: selected[0] };
      accountId = body.tenancy_ocid;
      await new OciApi(credentials, body.endpoint).compartments();
    }
    const [secret, fallback] = key(c.env);
    const now = new Date().toISOString();
    const connection: Connection = { id: crypto.randomUUID(), tenant_id: tenant(c), name: body.name.trim(), provider, account_id: accountId, regions: selected, endpoint: body.endpoint ?? null, created_at: now, updated_at: now };
    await createConnection(c.env.SOC_MONITOR_DB, { ...connection, encrypted_credentials: await encryptCredentials(credentials, secret, fallback) });
    return c.json(publicView(connection), 201);
  } catch (e) { return caught(c, e); }
});
app.patch("/connections/:id", async (c) => {
  const body: any = await c.req.json().catch(() => null);
  const existing = await getConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"));
  if (!existing) return bad(c, "Connection not found", 404);
  const selected = body && regions(body.regions, existing.provider);
  if (!body || typeof body.name !== "string" || !body.name.trim() || body.name.length > 100 || !selected) return bad(c, "Provide a name and 1 to 8 valid regions");
  return (await updateConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"), body.name.trim(), selected)) ? c.json({ ok: true }) : bad(c, "Connection not found", 404);
});
app.delete("/connections/:id", async (c) => (await deleteConnection(c.env.SOC_MONITOR_DB, tenant(c), c.req.param("id"))) ? c.json({ ok: true }) : bad(c, "Connection not found", 404));

app.post("/connections/:id/scan", async (c) => {
  const db = c.env.SOC_MONITOR_DB;
  const row = await getConnection(db, tenant(c), c.req.param("id"));
  if (!row) return bad(c, "Connection not found", 404);
  try {
    const [secret, fallback] = key(c.env);
    const credentials = await decryptCredentials(row.encrypted_credentials, secret, fallback);
    let api: AwsApi | GcpApi | AzureApi | OciApi;
    let outcomes: Array<{ resource: string; status: "pass" | "fail" | "error"; detail: string; check: { id: string; title: string; severity: "low" | "medium" | "high" | "critical"; service: string; cis: string; remediation: string } }>;
    let checks: Array<{ id: string }>;
    if (row.provider === "aws") {
      api = new AwsApi({ credentials: credentials as AwsCredentials, endpoint: row.endpoint ?? undefined });
      outcomes = await runAwsChecks({ api, accountId: row.account_id, regions: row.regions });
      checks = AWS_CHECKS;
    } else if (row.provider === "gcp") {
      api = new GcpApi(credentials as GcpCredentials, row.endpoint ?? undefined);
      outcomes = await runGcpChecks({ api, project: row.account_id, regions: row.regions });
      checks = GCP_CHECKS;
    } else if (row.provider === "azure") {
      api = new AzureApi(credentials as AzureCredentials, row.endpoint ?? undefined);
      outcomes = await runAzureChecks({ api, subscription: row.account_id, regions: row.regions });
      checks = AZURE_CHECKS;
    } else {
      api = new OciApi(credentials as OciCredentials, row.endpoint ?? undefined);
      outcomes = await runOciChecks({ api, tenancy: row.account_id, regions: row.regions });
      checks = OCI_CHECKS;
    }
    const at = new Date().toISOString();
    const all = outcomes.map(({ check, ...r }) => ({ ...r, check_id: check.id, title: check.title, severity: check.severity, service: check.service, cis: check.cis, remediation: check.remediation }));
    let created = 0;
    for (const r of all) {
      const stored: StoredResult = { ...r, connection_id: row.id, first_seen: at, last_seen: at, resolved: r.status === "pass", situation_id: null };
      const newlyFailed = await saveResult(db, tenant(c), row.id, stored);
      if (!newlyFailed || !["high", "critical"].includes(r.severity)) continue;
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${tenant(c)}\0${row.id}\0${r.check_id}\0${r.resource}`));
      const id = `cspm-${Array.from(new Uint8Array(digest)).slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("")}`;
      const event: DashboardEvent = { event_id: id, tenant_id: tenant(c), timestamp: at, customer_id: row.account_id, category: "posture", title: r.title, severity: r.severity, confidence: 1, source_systems: ["cspm", row.provider], status: "active", summary: `${r.resource}: ${r.detail}`, linked_records: { cloud_account: row.account_id, resource: r.resource, check: r.check_id } };
      await upsertDashboardEvent(db, event, tenant(c));
      const corr = await correlateDashboardEvent(db, event, tenant(c));
      await setResultSituation(db, tenant(c), row.id, r.check_id, r.resource, corr.situation.id);
      created++;
    }
    for (const check of checks) {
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
