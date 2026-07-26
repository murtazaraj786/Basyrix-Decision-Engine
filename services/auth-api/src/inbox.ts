/**
 * Inbound mail record-keeping. Cloudflare Email Routing (free, unlimited, every plan) hands each
 * message addressed to @basyrix.com to this Worker's email() handler in src/index.ts; this module
 * is where that handler persists a record of it.
 *
 * Deliberately metadata-only for now (from/to/subject/message-id/size), not full MIME body
 * parsing -- there's no concrete consumer yet (support@ ticketing, reply-threading) that needs the
 * body, and parsing it now would mean picking a MIME library and a storage shape for content
 * neither this repo nor the user has asked for. This gives an auditable "what came in, when" log
 * to build on -- same reasoning services/automations-api's workflow_runs log started as a one-line
 * summary rather than full execution traces.
 *
 * Same lazy CREATE TABLE IF NOT EXISTS idiom as every other D1-backed store in this repo. Reuses
 * AUTH_DB rather than a new database -- this account is already at Cloudflare's 10-D1 Free-plan
 * limit (confirmed via d1_databases_list), and auth-api already owns unrelated auxiliary tables
 * there (login_attempts, password_reset_tokens) for the same reason.
 */

export interface InboundEmailRecord {
  id: string;
  message_id: string | null;
  from_address: string;
  to_address: string;
  subject: string | null;
  raw_size: number;
  received_at: string;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS inbound_email (
  id TEXT PRIMARY KEY,
  message_id TEXT,
  from_address TEXT NOT NULL,
  to_address TEXT NOT NULL,
  subject TEXT,
  raw_size INTEGER NOT NULL,
  received_at TEXT NOT NULL
)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  schemaReady = true;
}

export async function recordInboundEmail(
  db: D1Database,
  input: { message_id: string | null; from_address: string; to_address: string; subject: string | null; raw_size: number }
): Promise<InboundEmailRecord> {
  await ensureSchema(db);
  const record: InboundEmailRecord = { id: crypto.randomUUID(), received_at: new Date().toISOString(), ...input };
  await db
    .prepare("INSERT INTO inbound_email (id, message_id, from_address, to_address, subject, raw_size, received_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(record.id, record.message_id, record.from_address, record.to_address, record.subject, record.raw_size, record.received_at)
    .run();
  return record;
}

/**
 * Admin-only inbox view -- see GET /inbound-email in index.ts. Orders by SQLite's implicit
 * `rowid` (present on any table without WITHOUT ROWID, which this one isn't) rather than
 * `received_at`: two messages recorded within the same millisecond would tie on the text
 * timestamp and fall back to storage-defined order, whereas rowid always reflects true insertion
 * order.
 */
export async function listInboundEmail(db: D1Database, limit = 100): Promise<InboundEmailRecord[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM inbound_email ORDER BY rowid DESC LIMIT ?").bind(limit).all<InboundEmailRecord>();
  return results ?? [];
}
