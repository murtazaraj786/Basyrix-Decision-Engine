/** Authenticated training labs. A session owns one sleeping Container and durable D1 progress. */
import { Container } from "@cloudflare/containers";
import { createFrontendWorker } from "../../shared/frontend.js";
import { canAccess } from "../../../services/shared/auth/permissions";
import { EXERCISES, exercise, type Provider } from "./catalog";
import { PORTS, assessLab, inspectLab, labExists, repairLab, seedLab, type LabFetch } from "./engine";

class LabContainer extends Container { sleepAfter = "15m"; enableInternet = false; }
export class AwsLab extends LabContainer {
  defaultPort = 4566;
  envVars = { FLOCI_SERVICES_EC2_MOCK: "true", FLOCI_SERVICES_EC2_VPC_NETWORKS_ENABLED: "false", FLOCI_SERVICES_EC2_PUBLISH_SECURITY_GROUP_PORTS: "false", FLOCI_SERVICES_EC2_VOLUME_BLOCK_DEVICES: "false", FLOCI_SERVICES_EC2_RECONCILE_CONTAINERS_ON_STARTUP: "false" };
}
export class GcpLab extends LabContainer {
  defaultPort = 4588;
  envVars = { FLOCI_GCP_SERVICES_CLOUDRUN_MOCK: "true", FLOCI_GCP_SERVICES_CLOUDSQL_MOCK: "true", FLOCI_GCP_SERVICES_GKE_MOCK: "true", FLOCI_GCP_SERVICES_KAFKA_MOCK: "true" };
}
export class AzureLab extends LabContainer {
  defaultPort = 4577;
  envVars = { FLOCI_AZ_SERVICES_POSTGRES_MOCKED: "true", FLOCI_AZ_SERVICES_MYSQL_MOCKED: "true" };
}
export class OciLab extends LabContainer {
  defaultPort = 4599;
  envVars = { FLOCI_OCI_SERVICES_FUNCTIONS_MOCK: "true", FLOCI_OCI_SERVICES_OKE_MOCK: "true" };
}

interface Env {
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
    await seedLab(lab.provider, fetcher);
  }
  for (const action of JSON.parse(row.actions_json) as string[]) await repairLab(lab.provider, action, fetcher);
  return fetcher;
}
async function saveAssessment(db: D1Database, row: Session, result: Awaited<ReturnType<typeof assessLab>>) {
  const status = result.complete ? "complete" : "active";
  const now = new Date().toISOString();
  const saved = JSON.stringify({ ...result, assessed_at: now });
  const changed = await db.prepare("UPDATE training_lab_sessions SET status=?,score=?,result_json=?,updated_at=? WHERE id=? AND operation_token=?").bind(status, result.score, saved, now, row.id, row.operation_token).run();
  if (!changed.meta.changes) throw new LabError("Lab operation expired. Run another scan.", 409);
  return { ...publicSession({ ...row, status, score: result.score, result_json: saved, updated_at: now }), exercise: exercise(row.exercise_id) };
}
async function api(request: Request, env: Env): Promise<Response> {
  if (request.method === "POST" && request.headers.get("origin") && request.headers.get("origin") !== new URL(request.url).origin) return fail("Use the labs site to change a session", 403);
  if (Number(request.headers.get("content-length") ?? 0) > 16384) return fail("Lab request is too large", 413);
  const auth = await identity(request, env);
  if (auth instanceof Response) return auth;
  await ensureSchema(env.LAB_DB);
  const route = new URL(request.url).pathname.split("/").filter(Boolean).slice(2);
  const [id, action] = route;
  if (route.length > 2) return fail("Route not found", 404);
  const method = request.method;
  if (!id && method === "GET") {
    const rows = await env.LAB_DB.prepare("SELECT * FROM training_lab_sessions WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC LIMIT 50").bind(auth.tenant_id, auth.subject).all<Session>();
    return json({ exercises: EXERCISES, sessions: rows.results.map(publicSession) });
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
  if (method === "GET" && !action) return json({ ...publicSession(existing), exercise: exercise(existing.exercise_id) });
  if (method === "GET" && action === "report") {
    if (!existing.result_json) return fail("Run a scan before downloading an assessment", 409);
    const assessment = JSON.parse(existing.result_json);
    return Response.json({ session_id: existing.id, learner: auth.subject, exercise: exercise(existing.exercise_id), assessed_at: assessment.assessed_at, assessment }, { headers: { "cache-control": "no-store", "content-disposition": `attachment; filename="basyrix-lab-${existing.id}.json"` } });
  }
  if (method !== "POST" || !["scan", "fix", "inspect", "end"].includes(action)) return fail("Route not found", 404);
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
    if (method === "POST" && action === "scan") {
      const fetcher = await ready(env, row);
      return json(await saveAssessment(env.LAB_DB, row, await assessLab(lab, fetcher)));
    }
    if (method === "POST" && action === "fix") {
      const body = await readBody(request) as { objective_id?: string } | null;
      const objective = lab.objectives.find((o) => o.id === body?.objective_id);
      if (!objective) return fail("Choose a listed objective");
      const fetcher = await ready(env, row);
      const actions = JSON.parse(row.actions_json) as string[];
      await repairLab(lab.provider, objective.id, fetcher);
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path !== "/api/labs" && !path.startsWith("/api/labs/")) return frontend.fetch(request, env);
    try { return await api(request, env); }
    catch (error) { return fail(error instanceof Error ? error.message : "Lab request failed", error instanceof LabError ? error.status : 502); }
  },
};
