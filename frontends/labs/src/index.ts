/** Authenticated training labs. A session owns one sleeping Container and durable D1 progress. */
import { PLAYGROUND_RECIPES, invalidateReadiness, seedPlayground, runCloudRequest, validatePlan, type CloudRequest } from "./playground";
import { estimateCost, PRICING_OPTIONS, validateEstimate, type PricingEnv } from "./pricing";
import { CONSOLE_HOST, allowedConsolePath, consoleHeaders, consoleHtml, consoleTarget, type ConsoleOperation } from "./console";
import { Container } from "@cloudflare/containers";
import { createFrontendWorker } from "../../shared/frontend.js";
import { withAccessPerimeter } from "../../shared/access-perimeter.js";
import { canAccess } from "../../../services/shared/auth/permissions";
import { EXERCISES, PLAYGROUNDS, exercise, type Provider } from "./catalog";
import { PORTS, assessLab, inspectLab, labExists, repairLab, seedLab, type LabFetch } from "./engine";

class LabContainer extends Container { sleepAfter = "15m"; enableInternet = false; }
const consoleEnv = { PORT: "4500", AWS_ACCESS_KEY_ID: "lab", AWS_SECRET_ACCESS_KEY: "lab", AWS_REGION: "us-east-1", FLOCI_ENDPOINT: "http://localhost:4566", FLOCI_GCP_ENDPOINT: "http://localhost:4588", FLOCI_AZURE_ENDPOINT: "http://localhost:4577", FLOCI_AZURE_SUBSCRIPTION_ID: "00000000-0000-0000-0000-000000000001", FLOCI_AZURE_RESOURCE_GROUP: "basyrix-lab", FLOCI_OCI_ENDPOINT: "http://localhost:4599" };
export class AwsLab extends LabContainer {
  defaultPort = 4566;
  envVars = { ...consoleEnv, FLOCI_SERVICES_EC2_MOCK: "true", FLOCI_SERVICES_EC2_VPC_NETWORKS_ENABLED: "false", FLOCI_SERVICES_EC2_PUBLISH_SECURITY_GROUP_PORTS: "false", FLOCI_SERVICES_EC2_VOLUME_BLOCK_DEVICES: "false", FLOCI_SERVICES_EC2_RECONCILE_CONTAINERS_ON_STARTUP: "false" };
}
export class GcpLab extends LabContainer {
  defaultPort = 4588;
  envVars = { ...consoleEnv, FLOCI_GCP_SERVICES_CLOUDRUN_MOCK: "true", FLOCI_GCP_SERVICES_CLOUDSQL_MOCK: "true", FLOCI_GCP_SERVICES_GKE_MOCK: "true", FLOCI_GCP_SERVICES_KAFKA_MOCK: "true" };
}
export class AzureLab extends LabContainer {
  defaultPort = 4577;
  envVars = { ...consoleEnv, FLOCI_AZ_SERVICES_POSTGRES_MOCKED: "true", FLOCI_AZ_SERVICES_MYSQL_MOCKED: "true" };
}
export class OciLab extends LabContainer {
  defaultPort = 4599;
  envVars = { ...consoleEnv, FLOCI_OCI_SERVICES_FUNCTIONS_MOCK: "true", FLOCI_OCI_SERVICES_OKE_MOCK: "true" };
}

interface Env extends PricingEnv {
  AUTH_API: Fetcher; ASSETS: Fetcher; LAB_DB: D1Database;
  AWS_LAB: DurableObjectNamespace<AwsLab>; GCP_LAB: DurableObjectNamespace<GcpLab>;
  AZURE_LAB: DurableObjectNamespace<AzureLab>; OCI_LAB: DurableObjectNamespace<OciLab>;
}
interface Identity { kind: string; subject: string; tenant_id: string; roles: string[] }
interface Session {
  id: string; tenant_id: string; user_id: string; exercise_id: string; status: string;
  actions_json: string; score: number | null; result_json: string | null; created_at: string; updated_at: string;
  operation_token?: string | null;
}
const frontend = createFrontendWorker({ requiredSurface: "secops", page: "/labs.html", aliases: ["/labs"], apiRoutes: [{ binding: "AUTH_API", prefixes: ["/auth"] }] });
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { "cache-control": "no-store" } });
const fail = (detail: string, status = 400) => json({ detail }, status);
class LabError extends Error { constructor(message: string, public status: number) { super(message); } }

async function readBody(request: Request): Promise<any> {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder();
  let size = 0, text = "";
  for (;;) {
    const part = await reader.read();
    if (part.done) break;
    size += part.value.byteLength;
    if (size > 16384) { await reader.cancel(); throw new LabError("Lab request is too large", 413); }
    text += decoder.decode(part.value, { stream: true });
  }
  try { return JSON.parse(text + decoder.decode()); } catch { return null; }
}

async function ensureSchema(db: D1Database) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS training_lab_sessions (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, exercise_id TEXT NOT NULL,
    status TEXT NOT NULL, actions_json TEXT NOT NULL DEFAULT '[]', score INTEGER,
    result_json TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    operation_token TEXT, operation_until INTEGER
  )`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS training_lab_operations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, operation_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_training_lab_operations ON training_lab_operations(session_id,seq)").run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_training_lab_owner ON training_lab_sessions(tenant_id,user_id,created_at)").run();
  await db.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_training_lab_active ON training_lab_sessions(tenant_id,user_id,exercise_id) WHERE status IN ('starting','active','complete')").run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS training_lab_daily_usage (
    tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, day TEXT NOT NULL, starts INTEGER NOT NULL,
    PRIMARY KEY(tenant_id,user_id,day)
  )`).run();
}
async function identity(request: Request, env: Env): Promise<Identity | Response> {
  const url = new URL("/auth/me", request.url);
  const response = await env.AUTH_API.fetch(new Request(url, { headers: request.headers }));
  if (!response.ok) return fail("Sign in to use cloud labs", [401, 403].includes(response.status) ? response.status : 502);
  const auth = await response.json() as Identity;
  if (auth.kind !== "session" || !canAccess(auth.roles ?? [], "secops", "read")) return fail("Lab access requires a Basyrix account", 403);
  return auth;
}
async function owned(db: D1Database, auth: Identity, id: string): Promise<Session | null> {
  return db.prepare("SELECT * FROM training_lab_sessions WHERE id=? AND tenant_id=? AND user_id=?").bind(id, auth.tenant_id, auth.subject).first<Session>();
}
function publicSession(row: Session) {
  return { id: row.id, exercise_id: row.exercise_id, status: row.status, actions: JSON.parse(row.actions_json), score: row.score, results: row.result_json ? JSON.parse(row.result_json) : null, created_at: row.created_at, updated_at: row.updated_at };
}
function container(env: Env, provider: Provider, id: string) {
  const ns = { aws: env.AWS_LAB, gcp: env.GCP_LAB, azure: env.AZURE_LAB, oci: env.OCI_LAB }[provider];
  return ns.getByName(id);
}
function labFetcher(env: Env, provider: Provider, id: string): LabFetch {
  const stub = container(env, provider, id);
  return async (request) => {
    const url = new URL(request.url);
    const target = new URL(url.pathname + url.search, `http://localhost:${PORTS[provider]}`);
    const forwarded = new Request(target, request);
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        const response = await stub.fetch(forwarded.clone());
        if (![502, 503, 504].includes(response.status) || attempt === 3) return response;
      } catch (error) { if (attempt === 3) throw error; }
      await new Promise((resolve) => setTimeout(resolve, 800 * (attempt + 1)));
    }
    throw new Error("Lab container did not become ready");
  };
}
async function ready(env: Env, row: Session) {
  const lab = exercise(row.exercise_id)!;
  const fetcher = labFetcher(env, lab.provider, row.id);
  if (!await labExists(lab.provider, fetcher)) {
    if (lab.track === "Cloud engineering") await seedPlayground(lab.provider, fetcher);
    else await seedLab(lab.provider, fetcher);
    const journal = await env.LAB_DB.prepare("SELECT operation_json FROM training_lab_operations WHERE session_id=? ORDER BY seq").bind(row.id).all<{ operation_json: string }>();
    try {
      for (const action of JSON.parse(row.actions_json) as string[]) await repairLab(lab.provider, action, fetcher);
      if (journal.results.length) {
        for (const entry of journal.results) {
          const operation = JSON.parse(entry.operation_json);
          if (operation.repair) await repairLab(lab.provider, operation.repair, fetcher);
          else if (operation.console) {
            const response = await consoleFetch(env, lab.provider, row.id, operation.console);
            if (!response.ok && response.status !== 409 && !(response.status === 404 && operation.console.method === "DELETE")) throw new LabError("Could not restore console changes", 502);
          } else {
            const result = await runCloudRequest(lab.provider, operation.request, fetcher);
            // Repeatable creates can return Conflict when replaying an ordered journal.
            if (result.status >= 400 && result.status !== 409 && !(result.status === 404 && operation.request.method === "DELETE")) throw new LabError("Could not restore the playground deployment", 502);
          }
        }
      }
    } catch (error) {
      await invalidateReadiness(lab.provider, fetcher);
      throw error;
    }
  }
  return fetcher;
}
/** Persist only while the current lease still owns the session. */
async function journalOperation(db: D1Database, row: Session, operation: { request?: CloudRequest; repair?: string; console?: ConsoleOperation }) {
  const saved = await db.prepare(`INSERT INTO training_lab_operations(session_id,operation_json,created_at)
    SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM training_lab_sessions WHERE id=? AND operation_token=?)`).bind(row.id, JSON.stringify(operation), new Date().toISOString(), row.id, row.operation_token).run();
  if (!saved.meta.changes) throw new LabError("Lab operation expired. Check the resources before trying again.", 409);
}
async function saveAssessment(db: D1Database, row: Session, result: Awaited<ReturnType<typeof assessLab>>) {
  const status = result.complete ? "complete" : "active";
  const now = new Date().toISOString();
  const saved = JSON.stringify({ ...result, assessed_at: now });
  const changed = await db.prepare("UPDATE training_lab_sessions SET status=?,score=?,result_json=?,updated_at=? WHERE id=? AND operation_token=?").bind(status, result.score, saved, now, row.id, row.operation_token).run();
  if (!changed.meta.changes) throw new LabError("Lab operation expired. Run another scan.", 409);
  return { ...publicSession({ ...row, status, score: result.score, result_json: saved, updated_at: now }), exercise: exercise(row.exercise_id) };
}
/** Forward only emulator console headers, never portal cookies or bearer tokens. */
async function consoleFetch(env: Env, provider: Provider, id: string, operation: ConsoleOperation) {
  const headers: Record<string,string> = {};
  if (operation.content_type) headers["content-type"] = operation.content_type;
  if (operation.account) headers["x-floci-account-id"] = operation.account;
  const payload = operation.body === undefined ? undefined : operation.body_encoding === "base64" ? Uint8Array.from(atob(operation.body), (char) => char.charCodeAt(0)) : operation.body;
  if (payload !== undefined) headers["content-length"] = String(typeof payload === "string" ? new TextEncoder().encode(payload).byteLength : payload.byteLength);
  return container(env, provider, id).containerFetch(new Request("http://localhost:4500" + operation.path, { method: operation.method, headers, body: payload }), 4500);
}
async function consoleApi(request: Request, env: Env) {
  const target = consoleTarget(request);
  if (!target) return fail("Open the console from your lab session", 400);
  const auth = await identity(request, env); if (auth instanceof Response) return auth;
  await ensureSchema(env.LAB_DB);
  const row = await owned(env.LAB_DB, auth, target.id);
  if (!row) return fail("Lab session not found", 404);
  if (row.status === "ended") return fail("This lab has ended", 410);
  const lab = exercise(row.exercise_id)!;
  if (!allowedConsolePath(target.url.pathname, lab.provider)) return fail("This console belongs to " + lab.provider.toUpperCase(), 404);
  const write = !["GET", "HEAD"].includes(request.method);
  if (write && request.headers.get("origin") !== "https://" + CONSOLE_HOST) return fail("Use your embedded console to change resources", 403);
  if (request.headers.get("upgrade")) return fail("Runtime terminals are not available in hosted labs", 409);
  let body: string | undefined;
  if (write) {
    // Keep console journal entries bounded, including small training object uploads.
    if (Number(request.headers.get("content-length") ?? 0) > 65536) return fail("Console writes are limited to 64 KB", 413);
    const reader = request.body?.getReader(); let bytes = 0; const parts: Uint8Array[] = [];
    if (reader) for (;;) { const chunk = await reader.read(); if (chunk.done) break; bytes += chunk.value.length; if (bytes > 65536) { await reader.cancel(); return fail("Console writes are limited to 64 KB", 413); } parts.push(chunk.value); }
    const payload = new Uint8Array(bytes); let offset = 0; for (const part of parts) { payload.set(part, offset); offset += part.length; } body = btoa(Array.from(payload, (byte) => String.fromCharCode(byte)).join(""));
  }
  const html = !target.url.pathname.startsWith("/api/") && !target.url.pathname.startsWith("/assets/");
  let lease: Session | null = null;
  if (write || html) {
    const token = crypto.randomUUID();
    lease = await env.LAB_DB.prepare("UPDATE training_lab_sessions SET operation_token=?,operation_until=? WHERE id=? AND (operation_until IS NULL OR operation_until<?) RETURNING *").bind(token, Date.now()+300000, row.id, Date.now()).first<Session>();
    if (!lease) return fail("A lab operation is running. Reload the console when it finishes.", 409);
  }
  try {
    if (lease) await ready(env, lease);
    if (write) {
      const used = await env.LAB_DB.prepare("SELECT COUNT(*) AS count FROM training_lab_operations WHERE session_id=?").bind(row.id).first<{count:number}>();
      if ((used?.count ?? 0) >= 100) return fail("This session has reached its 100 operation limit", 429);
    }
    const operation: ConsoleOperation = { method: request.method, path: target.url.pathname+target.url.search, body, body_encoding: write ? "base64" : undefined, content_type: request.headers.get("content-type") ?? undefined, account: request.headers.get("x-floci-account-id") ?? undefined };
    const upstream = await consoleFetch(env, lab.provider, row.id, operation);
    if (write && upstream.ok) {
      await journalOperation(env.LAB_DB, lease!, { console: operation });
      await env.LAB_DB.prepare("UPDATE training_lab_sessions SET score=NULL,result_json=NULL,status='active',updated_at=? WHERE id=? AND operation_token=?").bind(new Date().toISOString(),row.id,lease!.operation_token).run();
    }
    const headers = consoleHeaders(upstream.headers);
    if (target.url.pathname.replace(/\/$/, "") === "/api/clouds" && upstream.ok) {
      const clouds = await upstream.json() as {id:string}[];
      return new Response(JSON.stringify(clouds.filter((cloud) => cloud.id === lab.provider)), { headers });
    }
    if (html && upstream.headers.get("content-type")?.includes("text/html")) return new Response(consoleHtml(await upstream.text(), row.id, lab.provider), { status: upstream.status, headers });
    return new Response(upstream.body, { status: upstream.status, headers });
  } finally {
    if (lease) await env.LAB_DB.prepare("UPDATE training_lab_sessions SET operation_token=NULL,operation_until=NULL WHERE id=? AND operation_token=?").bind(row.id,lease.operation_token).run();
  }
}
async function api(request: Request, env: Env): Promise<Response> {
  if (request.method === "POST" && request.headers.get("origin") && request.headers.get("origin") !== new URL(request.url).origin) return fail("Use the labs site to change a session", 403);
  if (Number(request.headers.get("content-length") ?? 0) > 16384) return fail("Lab request is too large", 413);
  const auth = await identity(request, env);
  if (auth instanceof Response) return auth;
  const pricingPath = new URL(request.url).pathname;
  if (pricingPath === "/api/labs/pricing" && request.method === "GET") return json({ options: PRICING_OPTIONS, gcp_configured: Boolean(env.GCP_PRICING_API_KEY) });
  if (pricingPath === "/api/labs/pricing" && request.method === "POST") {
    let input;
    try { input = validateEstimate(await readBody(request)); } catch (error) { return fail(error instanceof Error ? error.message : "Invalid estimate"); }
    return json(await estimateCost(input, env));
  }
  await ensureSchema(env.LAB_DB);
  const route = new URL(request.url).pathname.split("/").filter(Boolean).slice(2);
  const [id, action] = route;
  if (route.length > 2) return fail("Route not found", 404);
  const method = request.method;
  if (!id && method === "GET") {
    const rows = await env.LAB_DB.prepare("SELECT * FROM training_lab_sessions WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC LIMIT 50").bind(auth.tenant_id, auth.subject).all<Session>();
    return json({ exercises: EXERCISES, playgrounds: PLAYGROUNDS, playground_recipes: PLAYGROUND_RECIPES, sessions: rows.results.map(publicSession) });
  }
  if (!id && method === "POST") {
    const body = await readBody(request) as { exercise_id?: string } | null;
    const lab = exercise(body?.exercise_id ?? "");
    if (!lab) return fail("Choose a listed exercise");
    const active = await env.LAB_DB.prepare("SELECT id FROM training_lab_sessions WHERE tenant_id=? AND user_id=? AND exercise_id=? AND status IN ('starting','active','complete') LIMIT 1").bind(auth.tenant_id, auth.subject, lab.id).first<{ id: string }>();
    if (active) return fail("Finish or end the current session for this exercise", 409);
    const now = new Date().toISOString();
    const row: Session = { id: crypto.randomUUID(), tenant_id: auth.tenant_id, user_id: auth.subject, exercise_id: lab.id, status: "starting", actions_json: "[]", score: null, result_json: null, created_at: now, updated_at: now };
    const day = now.slice(0, 10);
    // D1 batches are transactions: reserve both the session and its quota, or neither.
    const [inserted] = await env.LAB_DB.batch([
      env.LAB_DB.prepare(`INSERT OR IGNORE INTO training_lab_sessions(id,tenant_id,user_id,exercise_id,status,actions_json,score,result_json,created_at,updated_at)
        SELECT ?,?,?,?,?,?,?,?,?,? WHERE COALESCE((SELECT starts FROM training_lab_daily_usage WHERE tenant_id=? AND user_id=? AND day=?),0)<4`).bind(row.id,row.tenant_id,row.user_id,row.exercise_id,row.status,row.actions_json,row.score,row.result_json,row.created_at,row.updated_at,auth.tenant_id,auth.subject,day),
      env.LAB_DB.prepare(`INSERT INTO training_lab_daily_usage(tenant_id,user_id,day,starts)
        SELECT ?,?,?,1 WHERE EXISTS(SELECT 1 FROM training_lab_sessions WHERE id=? AND tenant_id=? AND user_id=?)
        ON CONFLICT(tenant_id,user_id,day) DO UPDATE SET starts=starts+1`).bind(auth.tenant_id,auth.subject,day,row.id,auth.tenant_id,auth.subject),
    ]);
    if (!inserted.meta.changes) {
      const existing = await env.LAB_DB.prepare("SELECT id FROM training_lab_sessions WHERE tenant_id=? AND user_id=? AND exercise_id=? AND status IN ('starting','active','complete')").bind(auth.tenant_id,auth.subject,lab.id).first();
      return existing ? fail("An exercise session is already starting", 409) : fail("Daily lab start limit reached. Try again tomorrow.", 429);
    }
    return json({ ...publicSession(row), exercise: lab }, 201);
  }
  if (!id) return fail("Route not found", 404);
  const existing = await owned(env.LAB_DB, auth, id);
  if (!existing) return fail("Lab session not found", 404);
  if (method === "GET" && action === "playground") {
    const operations = await env.LAB_DB.prepare("SELECT operation_json,created_at FROM training_lab_operations WHERE session_id=? ORDER BY seq").bind(id).all();
    return json({ provider: exercise(existing.exercise_id)!.provider, recipe: PLAYGROUND_RECIPES[exercise(existing.exercise_id)!.provider], operations: operations.results.map((entry: any) => ({ ...JSON.parse(entry.operation_json), created_at: entry.created_at })) });
  }
  if (method === "GET" && !action) return json({ ...publicSession(existing), exercise: exercise(existing.exercise_id) });
  if (method === "GET" && action === "report") {
    if (!existing.result_json) return fail("Run a scan before downloading an assessment", 409);
    const assessment = JSON.parse(existing.result_json);
    return Response.json({ session_id: existing.id, learner: auth.subject, exercise: exercise(existing.exercise_id), assessed_at: assessment.assessed_at, assessment }, { headers: { "cache-control": "no-store", "content-disposition": `attachment; filename="basyrix-lab-${existing.id}.json"` } });
  }
  if (method !== "POST" || !["scan", "fix", "inspect", "end", "deploy"].includes(action)) return fail("Route not found", 404);
  // Serialize changes across Worker instances. A lease also recovers from an interrupted request.
  const token = crypto.randomUUID();
  const row = await env.LAB_DB.prepare("UPDATE training_lab_sessions SET operation_token=?,operation_until=? WHERE id=? AND (operation_until IS NULL OR operation_until<?) RETURNING *").bind(token, Date.now() + 300000, id, Date.now()).first<Session>();
  if (!row) return fail("A lab operation is running. Wait for it to finish.", 409);
  try {
    const lab = exercise(row.exercise_id)!;
    if (method === "POST" && action === "end") {
      const changed = await env.LAB_DB.prepare("UPDATE training_lab_sessions SET status='ended',updated_at=? WHERE id=? AND operation_token=?").bind(new Date().toISOString(), id, token).run();
      if (!changed.meta.changes) return fail("Lab operation expired. Try again.", 409);
      await container(env, lab.provider, id).destroy();
      return json({ ok: true });
    }
    if (!["active", "starting", "complete"].includes(row.status)) return fail("This lab has ended", 409);
    if (action === "deploy") {
      let plan;
      try { plan = validatePlan(lab.provider, await readBody(request)); } catch (error) { return fail(error instanceof Error ? error.message : "Invalid deployment plan"); }
      const used = await env.LAB_DB.prepare("SELECT COUNT(*) AS count FROM training_lab_operations WHERE session_id=?").bind(id).first<{ count: number }>();
      if ((used?.count ?? 0) + plan.requests.length > 100) return fail("This session has reached its 100 operation limit. Start another session.", 429);
      const fetcher = await ready(env, row), results = [];
      for (const operation of plan.requests) {
        const response = await runCloudRequest(lab.provider, operation, fetcher);
        results.push({ request: operation, response });
        if (!["GET", "HEAD"].includes(operation.method) && response.status < 400) await journalOperation(env.LAB_DB, row, { request: operation });
        if (!response.passed) break;
      }
      // A playground edit invalidates a previous posture score until rescanned.
      const updated = await env.LAB_DB.prepare("UPDATE training_lab_sessions SET status='active',score=NULL,result_json=NULL,updated_at=? WHERE id=? AND operation_token=?").bind(new Date().toISOString(), id, token).run();
      if (!updated.meta.changes) return fail("Lab operation expired. Check the resources before trying again.", 409);
      return json({ name: plan.name, passed: results.length === plan.requests.length && results.every((result) => result.response.passed), completed: results.length, total: plan.requests.length, results });
    }
    if (method === "POST" && action === "scan") {
      if (lab.track === "Cloud engineering") return fail("Use Deploy and test to verify an engineering plan");
      const fetcher = await ready(env, row);
      return json(await saveAssessment(env.LAB_DB, row, await assessLab(lab, fetcher)));
    }
    if (method === "POST" && action === "fix") {
      const body = await readBody(request) as { objective_id?: string } | null;
      const objective = lab.objectives.find((o) => o.id === body?.objective_id);
      if (!objective) return fail("Choose a listed objective");
      const count = await env.LAB_DB.prepare("SELECT COUNT(*) AS count FROM training_lab_operations WHERE session_id=?").bind(id).first<{ count: number }>();
      if ((count?.count ?? 0) >= 100) return fail("This session has reached its 100 operation limit", 429);
      const fetcher = await ready(env, row);
      const actions = JSON.parse(row.actions_json) as string[];
      await repairLab(lab.provider, objective.id, fetcher);
      await journalOperation(env.LAB_DB, row, { repair: objective.id });
      if (!actions.includes(objective.id)) actions.push(objective.id);
      const changed = await env.LAB_DB.prepare("UPDATE training_lab_sessions SET actions_json=?,updated_at=? WHERE id=? AND operation_token=?").bind(JSON.stringify(actions), new Date().toISOString(), id, token).run();
      if (!changed.meta.changes) return fail("Lab operation expired. Try again.", 409);
      return json({ objective_id: objective.id, applied: true });
    }
    if (method === "POST" && action === "inspect") {
      const body = await readBody(request) as { path?: string } | null;
      const path = body?.path;
      if (typeof path !== "string" || path.length > 300 || !lab.objectives.some((o) => o.inspect === path)) return fail("Choose an API request for this exercise");
      const fetcher = await ready(env, row);
      return json(await inspectLab(lab.provider, path, fetcher));
    }
    return fail("Route not found", 404);
  } finally {
    await env.LAB_DB.prepare("UPDATE training_lab_sessions SET operation_token=NULL,operation_until=NULL WHERE id=? AND operation_token=?").bind(id, token).run();
  }
}

// Internal app (labs.basyrix.com and the sandbox console host): behind Basyrix Zero Trust
// (shared/access-perimeter.js), then its own session. ACCESS_AUD lists both Access applications.
export default withAccessPerimeter({
  async fetch(request: Request, env: Env): Promise<Response> {
    if (new URL(request.url).hostname === CONSOLE_HOST) {
      try { return await consoleApi(request, env); } catch (error) { return fail(error instanceof Error ? error.message : "Console request failed", 502); }
    }
    const path = new URL(request.url).pathname;
    if (path !== "/api/labs" && !path.startsWith("/api/labs/")) return frontend.fetch(request, env);
    try { return await api(request, env); }
    catch (error) { return fail(error instanceof Error ? error.message : "Lab request failed", error instanceof LabError ? error.status : 502); }
  },
});
