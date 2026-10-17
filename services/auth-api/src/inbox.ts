/**
 * Inbound mail record-keeping. Cloudflare Email Routing (free, unlimited, every plan) hands each
 * message addressed to @basyrix.com to this Worker's email() handler in src/index.ts; this module
 * is where that handler persists a record of it -- metadata always, plus parsed body and
 * attachments when MIME parsing succeeds (see handleInboundEmail in src/index.ts).
 *
 * Same lazy CREATE TABLE IF NOT EXISTS / ALTER TABLE idiom as every other D1-backed store in this
 * repo. Reuses AUTH_DB rather than a new database -- this account is already at Cloudflare's
 * 10-D1 Free-plan limit (confirmed via d1_databases_list), and auth-api already owns unrelated
 * auxiliary tables there (login_attempts, password_reset_tokens) for the same reason.
 */

// Large inline-image-laden HTML mail could otherwise strain D1 row-size practicality -- not a hard
// documented limit, just not worth risking. Real attached files go to R2 instead, uncapped.
const MAX_BODY_LENGTH = 500_000;

function truncateBody(value: string | null | undefined): string | null {
  if (!value) return null;
  return value.length > MAX_BODY_LENGTH ? value.slice(0, MAX_BODY_LENGTH) : value;
}

export interface InboundEmailSummary {
  id: string;
  message_id: string | null;
  /** SMTP envelope sender (Return-Path), often a bounce address. */
  from_address: string;
  /** Header From, null on rows recorded before it was kept. */
  header_from_address?: string | null;
  header_from_name?: string | null;
  to_address: string;
  subject: string | null;
  raw_size: number;
  received_at: string;
  forwarded_at: string | null;
  has_attachments: boolean;
}

export interface InboundEmailDetail extends InboundEmailSummary {
  body_text: string | null;
  body_html: string | null;
  attachments: InboundEmailAttachment[];
}

export interface InboundEmailAttachment {
  id: string;
  email_id: string;
  filename: string;
  content_type: string;
  size: number;
  r2_key: string;
  created_at: string;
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

const ATTACHMENTS_SCHEMA = `CREATE TABLE IF NOT EXISTS inbound_email_attachments (
  id TEXT PRIMARY KEY,
  email_id TEXT NOT NULL,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  r2_key TEXT NOT NULL,
  created_at TEXT NOT NULL
)`;

// Idempotent, same pattern already used elsewhere in this repo for adding columns to a live table
// (e.g. Phase 3's tenant-isolation columns) -- D1 has no "ADD COLUMN IF NOT EXISTS", so a failure
// here (column already exists) is expected on every run after the first and safely swallowed.
const BODY_COLUMNS: Array<[string, string]> = [
  ["body_text", "TEXT"],
  ["body_html", "TEXT"],
  ["forwarded_at", "TEXT"],
  // The header From (address and display name). `from_address` is the SMTP envelope sender,
  // which bulk senders set to a bounce address; see services/shared/mail-headers.ts.
  ["header_from_address", "TEXT"],
  ["header_from_name", "TEXT"],
];

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  await db.prepare(ATTACHMENTS_SCHEMA).run();
  for (const [column, type] of BODY_COLUMNS) {
    try {
      await db.prepare(`ALTER TABLE inbound_email ADD COLUMN ${column} ${type}`).run();
    } catch {
      // Column already exists -- expected on every run after the first.
    }
  }
  // mail-api files inbound mail into per-user mailboxes by envelope recipient, matched
  // case-insensitively as `lower(to_address) = ?`. An expression index on exactly that keeps each
  // mailbox's list and counts proportional to its own mail rather than every message ever received.
  // Best effort: it is an optimisation, and a failure here must never cost an inbound message.
  try {
    await db.prepare("CREATE INDEX IF NOT EXISTS inbound_email_to_lower ON inbound_email (lower(to_address))").run();
  } catch (error) {
    console.warn("inbound_email_to_lower index not created:", error instanceof Error ? error.message : error);
  }
  schemaReady = true;
}

export async function recordInboundEmail(
  db: D1Database,
  input: {
    message_id: string | null;
    from_address: string;
    header_from_address?: string | null;
    header_from_name?: string | null;
    to_address: string;
    subject: string | null;
    raw_size: number;
    body_text?: string | null;
    body_html?: string | null;
  }
): Promise<InboundEmailDetail> {
  await ensureSchema(db);
  const id = crypto.randomUUID();
  const received_at = new Date().toISOString();
  const body_text = truncateBody(input.body_text);
  const body_html = truncateBody(input.body_html);
  await db
    .prepare(
      "INSERT INTO inbound_email (id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, body_text, body_html, forwarded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)"
    )
    .bind(
      id,
      input.message_id,
      input.from_address,
      input.header_from_address ?? null,
      input.header_from_name ?? null,
      input.to_address,
      input.subject,
      input.raw_size,
      received_at,
      body_text,
      body_html
    )
    .run();
  return {
    id,
    message_id: input.message_id,
    from_address: input.from_address,
    header_from_address: input.header_from_address ?? null,
    header_from_name: input.header_from_name ?? null,
    to_address: input.to_address,
    subject: input.subject,
    raw_size: input.raw_size,
    received_at,
    forwarded_at: null,
    has_attachments: false,
    body_text,
    body_html,
    attachments: [],
  };
}

export async function recordInboundEmailAttachment(
  db: D1Database,
  input: { email_id: string; filename: string; content_type: string; size: number; r2_key: string }
): Promise<InboundEmailAttachment> {
  await ensureSchema(db);
  const record: InboundEmailAttachment = { id: crypto.randomUUID(), created_at: new Date().toISOString(), ...input };
  await db
    .prepare("INSERT INTO inbound_email_attachments (id, email_id, filename, content_type, size, r2_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(record.id, record.email_id, record.filename, record.content_type, record.size, record.r2_key, record.created_at)
    .run();
  return record;
}

export async function markInboundEmailForwarded(db: D1Database, id: string, forwarded_at: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE inbound_email SET forwarded_at = ? WHERE id = ?").bind(forwarded_at, id).run();
}

/**
 * Admin-only inbox list view -- see GET /inbound-email in index.ts. Lightweight columns only (no
 * body), to keep list responses small; full detail is GET /inbound-email/:id. Orders by SQLite's
 * implicit `rowid` (present on any table without WITHOUT ROWID, which this one isn't) rather than
 * `received_at`: two messages recorded within the same millisecond would tie on the text
 * timestamp and fall back to storage-defined order, whereas rowid always reflects true insertion
 * order.
 */
export async function listInboundEmail(db: D1Database, limit = 100): Promise<InboundEmailSummary[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare(
      "SELECT id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, forwarded_at FROM inbound_email ORDER BY rowid DESC LIMIT ?"
    )
    .bind(limit)
    .all<Omit<InboundEmailSummary, "has_attachments">>();
  const rows = results ?? [];
  if (rows.length === 0) return [];

  const { results: attachmentCounts } = await db
    .prepare(
      `SELECT email_id FROM inbound_email_attachments WHERE email_id IN (${rows.map(() => "?").join(",")})`
    )
    .bind(...rows.map((row) => row.id))
    .all<{ email_id: string }>();
  const withAttachments = new Set((attachmentCounts ?? []).map((row) => row.email_id));

  return rows.map((row) => ({ ...row, has_attachments: withAttachments.has(row.id) }));
}

/** Full detail for one message -- see GET /inbound-email/:id in index.ts. */
export async function getInboundEmail(db: D1Database, id: string): Promise<InboundEmailDetail | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM inbound_email WHERE id = ?").bind(id).first<
    Omit<InboundEmailSummary, "has_attachments"> & { body_text: string | null; body_html: string | null }
  >();
  if (!row) return null;

  const attachments = await listInboundEmailAttachments(db, id);
  return { ...row, has_attachments: attachments.length > 0, attachments };
}

export async function listInboundEmailAttachments(db: D1Database, email_id: string): Promise<InboundEmailAttachment[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM inbound_email_attachments WHERE email_id = ? ORDER BY rowid ASC")
    .bind(email_id)
    .all<InboundEmailAttachment>();
  return results ?? [];
}

export async function getInboundEmailAttachment(db: D1Database, email_id: string, attachment_id: string): Promise<InboundEmailAttachment | null> {
  await ensureSchema(db);
  return db
    .prepare("SELECT * FROM inbound_email_attachments WHERE id = ? AND email_id = ?")
    .bind(attachment_id, email_id)
    .first<InboundEmailAttachment>();
}
