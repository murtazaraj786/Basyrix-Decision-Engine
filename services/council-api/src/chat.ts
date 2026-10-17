import type { Env } from "./env";
import { resolveMode, callLive, type CouncilMember } from "./reasoners";
import { CHAT_FALLBACK_MODEL } from "./models";

/**
 * A shared, persistent group chat: multiple models (and one or more humans) in the same thread.
 * Unlike runCouncil() (independent responses -> anonymized ranking -> chairman synthesis ->
 * verification), this is deliberately lightweight -- every model just sees the full transcript,
 * labeled by speaker, and replies in plain text. That visible cross-talk (a model can see and
 * react to what another model just said, in the same turn's context) is the point: it's a group
 * conversation to build on each other in, not a governed decision pipeline. There's no gate, no
 * consensus score, no synthesis -- if a deliberated, authorized answer is what's needed, that's
 * what runCouncil()/POST /council/deliberate is for.
 */
export class ChatError extends Error {}

export interface ChatMessage {
  id: string;
  role: "user" | "member";
  member_id?: string;
  content: string;
  created_at: string;
  /**
   * Set when this "reply" is a failure notice rather than something a model said. Rendered in the
   * UI -- a member that fell over is exactly what an operator needs to see -- but withheld from the
   * transcript the models are given. See isSpoken().
   */
  error?: boolean;
  /**
   * Set when the member's own model failed and CHAT_FALLBACK_MODEL answered in its seat, so the UI
   * can say so. Holds the model that actually spoke; `fallback_reason` holds why the first failed.
   */
  answered_by?: string;
  fallback_reason?: string;
}

export interface ChatThread {
  thread_id: string;
  messages: ChatMessage[];
  created_at: string;
  updated_at: string;
}

const CHAT_SYSTEM_PROMPT =
  "You are one of several AI models in a shared group chat with a human and other AI models. " +
  "You can see the full conversation so far, including every other model's replies (each labeled " +
  "by its model id). Build on what others said, disagree with them, or extend their point when " +
  "it's useful -- reference another model by id when you're responding to something specific it " +
  "said. Reply with your own plain-text message directly: no JSON, no preamble like 'As an AI...'.";

function speakerLabel(message: ChatMessage): string {
  return message.role === "user" ? "Human" : (message.member_id ?? "model");
}

/** Legacy marker: threads written before ChatMessage.error existed stored failures as content. */
const LEGACY_ERROR_PREFIX = "⚠ ";

/**
 * Whether a stored message is something a participant actually said, and so belongs in the
 * transcript the models are shown.
 *
 * A failed member used to be persisted as an ordinary member message holding the error text, which
 * meant every later turn replayed lines like
 *
 *     council-member-1: ⚠ workers_ai returned no text from @cf/nvidia/nemotron-3-120b-a12b
 *
 * back to the models as though a colleague had contributed them. Because a member that fails once
 * usually fails again, the same line accumulated turn after turn, and the models -- correctly --
 * started describing what they saw: remarking on the repetition, speculating about duplicate
 * instances of themselves, and inventing ids to tell the copies apart. The conversation degraded
 * into commentary on its own broken transcript instead of answering anything.
 *
 * Failures still reach the human; they are simply not attributed to a speaker. The prefix check
 * covers threads already carrying poisoned history, which would otherwise stay poisoned for good.
 */
function isSpoken(message: ChatMessage): boolean {
  if (message.error) return false;
  return !(message.role === "member" && message.content.startsWith(LEGACY_ERROR_PREFIX));
}

function renderTranscript(history: ChatMessage[], latestUserMessage: string): string {
  const lines = history.filter(isSpoken).map((m) => `${speakerLabel(m)}: ${m.content}`);
  lines.push(`Human: ${latestUserMessage}`);
  return lines.join("\n\n");
}

/** Deterministic mock reply, good enough for dev/CI with no live credentials -- mirrors runCouncil's own mock fallback but for plain-text chat instead of the JSON-per-stage shape. */
function mockReply(member: CouncilMember, latestUserMessage: string): string {
  return `[mock:${member.provider}] ${member.id} acknowledges: "${latestUserMessage.slice(0, 80)}"`;
}

async function getMemberReply(env: Env, member: CouncilMember, transcript: string, latestUserMessage: string): Promise<string> {
  const mode = resolveMode(env, member.provider);
  return mode === "mock" ? mockReply(member, latestUserMessage) : callLive(env, member, CHAT_SYSTEM_PROMPT, transcript, "chat");
}

interface MemberReply {
  member_id: string;
  content: string;
  error?: string;
  answered_by?: string;
  fallback_reason?: string;
}

/**
 * One member's reply, with a second chance: a seat whose model times out or errors is answered by
 * CHAT_FALLBACK_MODEL instead of leaving a red failure card in the thread. Only when the fallback
 * fails too does the human see an error. Deliberation does not do this -- swapping a member's
 * model there would quietly change who is on the council.
 */
async function replyWithFallback(env: Env, member: CouncilMember, transcript: string, latestUserMessage: string): Promise<MemberReply> {
  try {
    return { member_id: member.id, content: await getMemberReply(env, member, transcript, latestUserMessage) };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    if (member.provider !== "workers_ai" || member.model === CHAT_FALLBACK_MODEL) {
      return { member_id: member.id, content: "", error: reason };
    }
    try {
      const content = await getMemberReply(env, { ...member, model: CHAT_FALLBACK_MODEL }, transcript, latestUserMessage);
      return { member_id: member.id, content, answered_by: CHAT_FALLBACK_MODEL, fallback_reason: reason };
    } catch (fallbackError) {
      const second = fallbackError instanceof Error ? fallbackError.message : String(fallbackError);
      return { member_id: member.id, content: "", error: `${reason}; fallback ${CHAT_FALLBACK_MODEL} also failed: ${second}` };
    }
  }
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS chat_threads (
  thread_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', ts TEXT NOT NULL, updated_at TEXT NOT NULL, data TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  try {
    await db.prepare("ALTER TABLE chat_threads ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'").run();
  } catch {
    // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
  }
  schemaReady = true;
}

async function loadRaw(db: D1Database, threadId: string, tenantId: string | null = "system"): Promise<ChatThread | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT * FROM chat_threads WHERE thread_id = ?").bind(threadId).first<{ data: string }>()
    : await db.prepare("SELECT * FROM chat_threads WHERE thread_id = ? AND tenant_id = ?").bind(threadId, tenantId).first<{ data: string }>();
  return row ? (JSON.parse(row.data) as ChatThread) : null;
}

async function persist(db: D1Database, thread: ChatThread, tenantId: string | null = "system"): Promise<void> {
  thread.updated_at = new Date().toISOString();
  if (tenantId === null) {
    await db.prepare("UPDATE chat_threads SET data = ?, updated_at = ? WHERE thread_id = ?").bind(JSON.stringify(thread), thread.updated_at, thread.thread_id).run();
    return;
  }
  await db
    .prepare("UPDATE chat_threads SET data = ?, updated_at = ? WHERE thread_id = ? AND tenant_id = ?")
    .bind(JSON.stringify(thread), thread.updated_at, thread.thread_id, tenantId)
    .run();
}

/** The one shared chat thread everyone lands in by default -- same well-known-id pattern as the "main" workspace. */
export const MAIN_CHAT_THREAD_ID = "main";

export function mainChatThreadId(tenantId: string): string {
  return `${MAIN_CHAT_THREAD_ID}:${tenantId}`;
}

/**
 * `persist: false` returns the empty thread without writing it. GET /council/chat is a read as far
 * as the permission middleware is concerned (need is derived from the HTTP method), so without
 * this a read-only role -- `demo` holds council:"read" -- would create a row simply by loading the
 * page. Readers get an identical-looking empty thread; the first actual writer persists it.
 */
export async function getOrCreateMainChatThread(db: D1Database, tenantId = "system", persist = true): Promise<ChatThread> {
  const id = mainChatThreadId(tenantId);
  const existing = await loadRaw(db, id, tenantId);
  if (existing) return existing;
  await ensureSchema(db);
  const now = new Date().toISOString();
  const thread: ChatThread = { thread_id: id, messages: [], created_at: now, updated_at: now };
  if (!persist) return thread;
  await db
    .prepare("INSERT OR IGNORE INTO chat_threads (thread_id, tenant_id, ts, updated_at, data) VALUES (?, ?, ?, ?, ?)")
    .bind(thread.thread_id, tenantId, now, now, JSON.stringify(thread))
    .run();
  return (await loadRaw(db, id, tenantId))!;
}

export async function postChatMessage(
  db: D1Database,
  threadId: string,
  input: { message: string; members: CouncilMember[]; env: Env },
  tenantId: string | null = "system"
): Promise<ChatThread> {
  if (!input.message.trim()) throw new ChatError("message must not be empty");
  if (input.members.length === 0) throw new ChatError("chat needs at least 1 member");

  const resolvedThreadId =
    threadId === MAIN_CHAT_THREAD_ID && tenantId !== null ? mainChatThreadId(tenantId) : threadId;
  const thread = await loadRaw(db, resolvedThreadId, tenantId);
  if (!thread) throw new ChatError(`no chat thread '${threadId}'`);

  const now = new Date().toISOString();
  const transcript = renderTranscript(thread.messages, input.message);
  thread.messages.push({ id: crypto.randomUUID(), role: "user", content: input.message, created_at: now });

  // Every member replies to the same transcript snapshot (the human's message plus everything
  // said before it) -- independent, parallel calls, since there's no ranking/ordering dependency
  // the way there is between runCouncil()'s respond/rank/synthesize/verify stages.
  const replies = await Promise.all(
    input.members.map((member) => replyWithFallback(input.env, member, transcript, input.message))
  );
  for (const reply of replies) {
    thread.messages.push({
      id: crypto.randomUUID(),
      role: "member",
      member_id: reply.member_id,
      content: reply.error ? `${LEGACY_ERROR_PREFIX}${reply.error}` : reply.content,
      created_at: new Date().toISOString(),
      ...(reply.error ? { error: true } : {}),
      ...(reply.answered_by ? { answered_by: reply.answered_by, fallback_reason: reply.fallback_reason } : {}),
    });
  }

  await persist(db, thread, tenantId);
  return thread;
}

/**
 * Empties the thread, keeping its id.
 *
 * There was previously no way to end a conversation, which matters more than "tidy UI": every turn
 * ships the whole transcript to every member, so a thread only ever gets more expensive and more
 * distracting to reason over. A conversation that went badly -- the models talking about the
 * conversation rather than the question -- stayed that way, because their own earlier replies are
 * genuine speech that isSpoken() cannot filter and should not: the fix for a poisoned transcript is
 * to withhold what nobody said, not to quietly edit what they did.
 *
 * The row is kept and blanked rather than deleted so the thread id stays stable for anyone holding
 * it, and so a reader with council:read still finds an (empty) thread instead of a 404.
 *
 * This is unrecoverable, which is the caller's business to confirm -- council.html asks first.
 */
export async function clearChatThread(db: D1Database, threadId: string, tenantId: string | null = "system"): Promise<ChatThread> {
  const resolvedThreadId =
    threadId === MAIN_CHAT_THREAD_ID && tenantId !== null ? mainChatThreadId(tenantId) : threadId;
  const thread = await loadRaw(db, resolvedThreadId, tenantId);
  if (!thread) throw new ChatError(`no chat thread '${threadId}'`);
  thread.messages = [];
  await persist(db, thread, tenantId);
  return thread;
}

/**
 * Deletes one message from the thread. Deleting something a person asked deletes the whole turn
 * (the question and the replies to it): replies left without their question would still be sent
 * to the models on the next turn, answering something nobody can see. Deleting a single reply
 * removes just that reply, for one bad or failed answer.
 *
 * Returns the updated thread. An id that isn't in the thread is a ChatError, not a silent no-op,
 * so a stale page finds out rather than believing it deleted something.
 */
export async function deleteChatMessage(
  db: D1Database,
  threadId: string,
  messageId: string,
  tenantId: string | null = "system"
): Promise<ChatThread> {
  const resolvedThreadId =
    threadId === MAIN_CHAT_THREAD_ID && tenantId !== null ? mainChatThreadId(tenantId) : threadId;
  const thread = await loadRaw(db, resolvedThreadId, tenantId);
  if (!thread) throw new ChatError(`no chat thread '${threadId}'`);
  const index = thread.messages.findIndex((m) => m.id === messageId);
  if (index === -1) throw new ChatError(`no message '${messageId}' in this chat`);
  let end = index + 1;
  if (thread.messages[index].role === "user") {
    while (end < thread.messages.length && thread.messages[end].role === "member") end++;
  }
  thread.messages.splice(index, end - index);
  await persist(db, thread, tenantId);
  return thread;
}

