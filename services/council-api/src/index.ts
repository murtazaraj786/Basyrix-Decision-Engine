import { HTTPException } from "hono/http-exception";
import { openSetupCredential, type SetupProvider } from "../../shared/auth/setup-vault";
import { Hono, type Context } from "hono";
import { runCouncil, writeSession, getSession, CouncilError, type RunCouncilOptions } from "./council";
import { getOrCreateMainChatThread, postChatMessage, clearChatThread, deleteChatMessage, ChatError } from "./chat";
import {
  createWorkspace,
  getWorkspace,
  getOrCreateMainWorkspace,
  mainWorkspaceId,
  addContext,
  addTask,
  updateTask,
  deleteTasks,
  deleteContext,
  decomposeGoal,
  WorkspaceError,
} from "./workspace";
import { POLICIES, DEFAULT_MEMBERS, DEFAULT_CHAIRMAN } from "./data";
import { WORKERS_AI_TEXT_MODELS, CHAT_FALLBACK_MODEL, RETIRED_WORKERS_AI_MODELS, UNLISTED_WORKERS_AI_MODELS, retiredWorkersAiModelIds } from "./models";
import { callLive, providerConfigured, resolveMode, ReasonerError, type CouncilMember, type Provider } from "./reasoners";
import type { Env } from "./env";
import { authenticate, requireRole, requireSurfaceAccess, tenantFilter, canAccess, type Action } from "../../shared/auth";
import type { AuthContext } from "../../shared/auth";
import { rateLimit } from "../../shared/rate-limit";
import { inputGuard, readJson } from "../../shared/validate";
import { DELIBERATE, MEMBER_CALL, CHAT, WORKSPACE, CONTEXT, TASK, TASK_PATCH, DECOMPOSE } from "./schemas";

type AppEnv = { Bindings: Env; Variables: { auth: AuthContext } };
const app = new Hono<AppEnv>();
app.use("*", rateLimit());
app.use("*", inputGuard());

/** ":id" with the well-known "main" resolved to this tenant's shared workspace. */
function workspaceParam(c: Context<AppEnv>): string {
  const id = c.req.param("id") ?? "";
  return id === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : id;
}

/**
 * Lets a caller bring its own API key(s) for a single request instead of relying on this
 * deployment's `wrangler secret` values. For API-key clients the request body's `api_keys` (e.g.
 * `{ anthropic, openai, openrouter }`) overlay onto env for that call only. Never persisted:
 * D1 only ever stores the resulting DeliberationRecord (members/responses/rankings/synthesis),
 * never the env used to produce it.
 */
function withApiKeyOverrides(env: Env, apiKeys: unknown): Env {
  if (typeof apiKeys !== "object" || apiKeys === null) return env;
  const keys = apiKeys as Record<string, unknown>;
  const overrides: Partial<Env> = {};
  if (typeof keys.anthropic === "string" && keys.anthropic) overrides.ANTHROPIC_API_KEY = keys.anthropic;
  if (typeof keys.openai === "string" && keys.openai) overrides.OPENAI_API_KEY = keys.openai;
  if (typeof keys.openrouter === "string" && keys.openrouter) overrides.OPENROUTER_API_KEY = keys.openrouter;
  return { ...env, ...overrides };
}

async function reasonerEnv(c: Context<AppEnv>, overrides: unknown): Promise<Env> {
  const env = c.env;
  const auth = c.get("auth");
  if (auth.kind !== "session") return withApiKeyOverrides(env, overrides);
  try {
    const rows = await env.AUTH_DB.prepare(
      "SELECT provider, envelope FROM setup_credentials WHERE tenant_id = ? AND owner = ?",
    ).bind(auth.tenant_id, auth.subject).all<{ provider: SetupProvider; envelope: string }>();
    const keys: Record<string, string> = {};
    for (const row of rows.results) {
      if (row.provider === "torq") continue;
      keys[row.provider] = await openSetupCredential(env.SETUP_VAULT_KEY, auth.tenant_id, auth.subject, row.provider, row.envelope);
    }
    return withApiKeyOverrides(env, keys);
  } catch {
    throw new HTTPException(503, { message: "Encrypted provider credentials are unavailable" });
  }
}

/** Preflight the whole selected panel so no paid or unrelated inference starts when there is
 * a known retired seat. The operator must choose a replacement themselves. */
function retiredSelectionDetail(members: readonly unknown[]): string | null {
  const retired = retiredWorkersAiModelIds(members);
  return retired.length ? "Retired Workers AI model(s): " + retired.join(", ") + ". Select replacement models or reset the panel in Connection setup > Council and Chat; no models were called." : null;
}

app.get("/health", (c) => c.json({ service: "council-api", status: "ok" }));

app.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS") {
    await next();
    return;
  }
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  // Deliberation is the one route here that spends real model tokens per call, so it demands its
  // own action rather than generic "write". A role holding council write still gets it (write
  // expands to every action on the surface); this only lets a *scoped API key* be issued that can
  // read Council without being able to run up a bill.
  const need: Action = c.req.path === "/council/deliberate" || c.req.path === "/council/complete" ? "deliberate" : c.req.method === "GET" ? "read" : "write";
  const accessError = requireSurfaceAccess(c, auth, "council", need);
  if (accessError) return accessError;
  c.set("auth", auth);
  await next();
});

app.get("/policies", (c) => c.json(Object.values(POLICIES)));

app.post("/council/deliberate", async (c) => {
  const parsed = await readJson(c, DELIBERATE);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  if (typeof body.query !== "string" || !body.query.trim()) {
    return c.json({ detail: "query is required" }, 400);
  }
  const members = Array.isArray(body.members) && body.members.length > 0 ? body.members : DEFAULT_MEMBERS;
  const chairman = body.chairman ?? DEFAULT_CHAIRMAN;
  const retired = retiredSelectionDetail([...members, chairman]);
  if (retired) return c.json({ detail: retired }, 422);
  const options: RunCouncilOptions = {
    members,
    chairman,
    query: body.query,
    policies: POLICIES,
    gatePolicyRef: body.gate_policy_ref,
    env: await reasonerEnv(c, body.api_keys),
  };
  try {
    const record = await runCouncil(options);
    await writeSession(c.env.COUNCIL_DB, record, c.get("auth").tenant_id);
    return c.json(record);
  } catch (error) {
    if (error instanceof CouncilError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

const PROVIDERS: readonly Provider[] = ["workers_ai", "self_hosted", "azure_foundry", "openrouter", "anthropic", "openai"];

/**
 * One completion from one Council model, for Basyrix Code (services/code-api). It exists so there is
 * a single model layer: the same catalogue, retirement check and encrypted provider keys as Council.
 * Platform admin only, because it is an unmetered prompt. Never falls back to another model or to
 * the mock: code written by a stand-in must not look like the chosen model's work.
 */
app.post("/council/complete", async (c) => {
  const denied = requireRole(c, c.get("auth"), ["admin"]);
  if (denied) return denied;
  const parsed = await readJson(c, MEMBER_CALL);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  const member = body.member as CouncilMember | undefined;
  if (!member || !PROVIDERS.includes(member.provider) || typeof member.model !== "string" || !member.model) return c.json({ detail: "member needs a provider and a model" }, 400);
  if (typeof body.system !== "string" || typeof body.prompt !== "string" || !body.prompt.trim()) return c.json({ detail: "system and prompt are required" }, 400);
  if (body.system.length + body.prompt.length > 400_000) return c.json({ detail: "the prompt is too long" }, 413);
  const retired = retiredSelectionDetail([member]);
  if (retired) return c.json({ detail: retired }, 422);
  const env = await reasonerEnv(c, undefined);
  if (!providerConfigured(env, member.provider) || resolveMode(env, member.provider) !== "live") return c.json({ detail: `${member.provider} is not set up. Add its key in Connection setup > Council and Chat.` }, 503);
  try {
    return c.json({ text: await callLive(env, member, body.system, body.prompt, "code"), model: member.model });
  } catch (error) {
    if (error instanceof ReasonerError) return c.json({ detail: error.message }, 502);
    throw error;
  }
});

/** Every hosted model the council can seat, plus the defaults, so Settings never drifts from what the API accepts. */
app.get("/council/models", (c) =>
  c.json({
    workers_ai: WORKERS_AI_TEXT_MODELS.map(({ id, label, note, paid }) => ({ id, label, note, paid: Boolean(paid) })),
    default_members: DEFAULT_MEMBERS,
    default_chairman: DEFAULT_CHAIRMAN,
    chat_fallback: CHAT_FALLBACK_MODEL,
    retired_workers_ai: RETIRED_WORKERS_AI_MODELS,
    unlisted_workers_ai: UNLISTED_WORKERS_AI_MODELS,
  })
);

app.get("/council/sessions/:id", async (c) => {
  const record = await getSession(c.env.COUNCIL_DB, (c.req.param("id") === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : c.req.param("id")), tenantFilter(c.get("auth")));
  return record ? c.json(record) : c.json({ detail: `no session '${c.req.param("id")}'` }, 404);
});

// The shared group chat -- every model sees the whole transcript and can react to what other
// models said, unlike /council/deliberate's governed respond/rank/synthesize/verify pipeline.
app.get("/council/chat", async (c) => {
  const auth = c.get("auth");
  return c.json(await getOrCreateMainChatThread(c.env.COUNCIL_DB, auth.tenant_id, canAccess(auth.roles, "council", "write")));
});

app.post("/council/chat", async (c) => {
  const parsed = await readJson(c, CHAT);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  if (typeof body.message !== "string" || !body.message.trim()) {
    return c.json({ detail: "message is required" }, 400);
  }
  const members = Array.isArray(body.members) && body.members.length > 0 ? body.members : DEFAULT_MEMBERS;
  const retired = retiredSelectionDetail(members);
  if (retired) return c.json({ detail: retired }, 422);
  try {
    const mainThread = await getOrCreateMainChatThread(c.env.COUNCIL_DB, c.get("auth").tenant_id); // create the tenant thread on first use
    const thread = await postChatMessage(c.env.COUNCIL_DB, mainThread.thread_id, {
      message: body.message,
      members,
      env: await reasonerEnv(c, body.api_keys),
    }, c.get("auth").tenant_id);
    return c.json(thread);
  } catch (error) {
    if (error instanceof ChatError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

/**
 * Starts the conversation over. DELETE resolves to council:"write" through the middleware's
 * method rule, which is the authority that already governs posting to the thread.
 *
 * Idempotent: clearing an already-empty (or never-used) thread succeeds, since the caller's intent
 * -- "leave me an empty thread" -- is satisfied either way.
 */
app.delete("/council/chat", async (c) => {
  const auth = c.get("auth");
  await getOrCreateMainChatThread(c.env.COUNCIL_DB, auth.tenant_id); // a thread that was only ever read has no row yet
  return c.json(await clearChatThread(c.env.COUNCIL_DB, "main", auth.tenant_id));
});

/** Deletes one message (a question deletes its whole turn). See deleteChatMessage. */
app.delete("/council/chat/messages/:messageId", async (c) => {
  const auth = c.get("auth");
  try {
    return c.json(await deleteChatMessage(c.env.COUNCIL_DB, "main", c.req.param("messageId"), auth.tenant_id));
  } catch (error) {
    if (error instanceof ChatError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.post("/workspaces", async (c) => {
  const parsed = await readJson(c, WORKSPACE);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  if (typeof body.name !== "string" || !body.name.trim()) {
    return c.json({ detail: "name is required" }, 400);
  }
  const ws = await createWorkspace(c.env.COUNCIL_DB, { name: body.name, participants: body.participants ?? [] }, c.get("auth").tenant_id);
  return c.json(ws);
});

// Registered ahead of the /:id param route below — a well-known shared workspace anyone can land
// in with no prior coordination (create-if-missing), rather than every browser/session getting
// its own private, disconnected workspace.
app.get("/workspaces/main", async (c) => {
  const auth = c.get("auth");
  const ws = await getOrCreateMainWorkspace(c.env.COUNCIL_DB, auth.tenant_id, canAccess(auth.roles, "council", "write"));
  return c.json(ws);
});

app.get("/workspaces/:id", async (c) => {
  const ws = await getWorkspace(c.env.COUNCIL_DB, (c.req.param("id") === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : c.req.param("id")), tenantFilter(c.get("auth")));
  return ws ? c.json(ws) : c.json({ detail: `no workspace '${c.req.param("id")}'` }, 404);
});

app.post("/workspaces/:id/context", async (c) => {
  const parsed = await readJson(c, CONTEXT);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  try {
    const ws = await addContext(c.env.COUNCIL_DB, (c.req.param("id") === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : c.req.param("id")), {
      type: body.type ?? "note",
      content: body.content,
      added_by: body.added_by,
    }, tenantFilter(c.get("auth")));
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.post("/workspaces/:id/tasks", async (c) => {
  const parsed = await readJson(c, TASK);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  try {
    const ws = await addTask(c.env.COUNCIL_DB, (c.req.param("id") === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : c.req.param("id")), { title: body.title, assigned_to: body.assigned_to }, tenantFilter(c.get("auth")));
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

app.patch("/workspaces/:id/tasks/:taskId", async (c) => {
  const parsed = await readJson(c, TASK_PATCH);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  try {
    const ws = await updateTask(c.env.COUNCIL_DB, workspaceParam(c), c.req.param("taskId"), {
      status: body.status,
      assigned_to: body.assigned_to,
    }, tenantFilter(c.get("auth")));
    return c.json(ws);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
});

/** DELETE resolves to council:"write" through the middleware's method rule, like POST/PATCH. */
async function workspaceDelete(c: Context<AppEnv>, run: (db: D1Database, id: string, tenant: string | null) => Promise<unknown>) {
  try {
    return c.json(await run(c.env.COUNCIL_DB, workspaceParam(c), tenantFilter(c.get("auth"))));
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    throw error;
  }
}
app.delete("/workspaces/:id/tasks", (c) => workspaceDelete(c, (db, id, t) => deleteTasks(db, id, undefined, t)));
app.delete("/workspaces/:id/tasks/:taskId", (c) => workspaceDelete(c, (db, id, t) => deleteTasks(db, id, c.req.param("taskId"), t)));
app.delete("/workspaces/:id/context", (c) => workspaceDelete(c, (db, id, t) => deleteContext(db, id, undefined, t)));
app.delete("/workspaces/:id/context/:entryId", (c) => workspaceDelete(c, (db, id, t) => deleteContext(db, id, c.req.param("entryId"), t)));

app.post("/workspaces/:id/decompose", async (c) => {
  const parsed = await readJson(c, DECOMPOSE);
  if (!parsed.ok) return parsed.response;
  const body = parsed.value;
  if (typeof body.goal !== "string" || !body.goal.trim()) {
    return c.json({ detail: "goal is required" }, 400);
  }
  const members = Array.isArray(body.members) && body.members.length > 0 ? body.members : DEFAULT_MEMBERS;
  const chairman = body.chairman ?? DEFAULT_CHAIRMAN;
  const retired = retiredSelectionDetail([...members, chairman]);
  if (retired) return c.json({ detail: retired }, 422);
  try {
    const result = await decomposeGoal(c.env.COUNCIL_DB, (c.req.param("id") === "main" ? mainWorkspaceId(c.get("auth").tenant_id) : c.req.param("id")), {
      goal: body.goal,
      members,
      chairman,
      env: await reasonerEnv(c, body.api_keys),
    }, c.get("auth").tenant_id);
    return c.json(result);
  } catch (error) {
    if (error instanceof WorkspaceError) return c.json({ detail: error.message }, 404);
    if (error instanceof CouncilError) return c.json({ detail: error.message }, 422);
    throw error;
  }
});

export default app;
