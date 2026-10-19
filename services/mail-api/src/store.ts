import { migrateOnce, schemaFingerprint } from "../../shared/migrate";
/**
 * D1 persistence for the mail surface.
 *
 * Lives in AUTH_DB alongside auth-api's tables (see env.ts for why there is no eleventh database),
 * with every table here prefixed `mail_`. Same lazy `CREATE TABLE IF NOT EXISTS` / guarded
 * `ALTER TABLE` idiom as every other D1-backed store in this repo -- D1 has no migration runner, so
 * the schema is asserted on first use in each isolate.
 *
 * Everything is tenant-scoped. `tenantFilter(auth)` from services/shared/auth returns null for a
 * platform operator and the caller's tenant for everyone else, and every read below takes that
 * value directly rather than re-deriving the rule -- the Phase 3 isolation pattern, applied here
 * from the start rather than retrofitted.
 */

import type { EncryptionMode, SealedEnvelope } from "./encryption";

export type MailFolder = "draft" | "outbox" | "sent" | "failed";

export interface MailMessageRow {
  id: string;
  tenant_id: string;
  user_id: string;
  folder: MailFolder;
  provider: string;
  provider_message_id: string | null;
  from_address: string;
  to_json: string;
  cc_json: string;
  bcc_json: string;
  subject: string;
  body_html: string | null;
  body_text: string | null;
  encryption_mode: EncryptionMode;
  sensitivity_label: string | null;
  envelope_json: string | null;
  error: string | null;
  conversation_id: string | null;
  in_reply_to: string | null;
  created_at: string;
  updated_at: string;
  sent_at: string | null;
}

export interface MailMessage extends Omit<MailMessageRow, "to_json" | "cc_json" | "bcc_json" | "envelope_json"> {
  to: string[];
  cc: string[];
  bcc: string[];
  envelope: SealedEnvelope | null;
  media: MailMediaRow[];
}

export interface MailMediaRow {
  id: string;
  message_id: string;
  tenant_id: string;
  content_id: string;
  filename: string;
  content_type: string;
  size: number;
  r2_key: string;
  kind: "image" | "video" | "audio" | "file";
  disposition: "inline" | "attachment";
  created_at: string;
}

export interface MailKeyRow {
  id: string;
  tenant_id: string;
  address: string;
  algorithm: string;
  public_key: string;
  fingerprint: string;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
}

export interface SecureLinkRow {
  id: string;
  message_id: string;
  tenant_id: string;
  recipient_address: string;
  token_hash: string;
  expires_at: string;
  max_opens: number;
  opens: number;
  created_at: string;
  last_opened_at: string | null;
  revoked_at: string | null;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS mail_message (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    folder TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_message_id TEXT,
    from_address TEXT NOT NULL,
    to_json TEXT NOT NULL,
    cc_json TEXT NOT NULL,
    bcc_json TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_html TEXT,
    body_text TEXT,
    encryption_mode TEXT NOT NULL,
    sensitivity_label TEXT,
    envelope_json TEXT,
    error TEXT,
    conversation_id TEXT,
    in_reply_to TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sent_at TEXT
  )`,
  // Local folders are listed per mailbox as `lower(from_address) = ? AND folder = ?`; this is the
  // index that query needs, or every mailbox load scans every message ever drafted or sent.
  `CREATE INDEX IF NOT EXISTS mail_message_from_folder ON mail_message (lower(from_address), folder)`,
  `CREATE TABLE IF NOT EXISTS mail_media (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    content_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    r2_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    disposition TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS mail_key (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    address TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS mail_secure_link (
    id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    recipient_address TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    max_opens INTEGER NOT NULL,
    opens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_opened_at TEXT,
    revoked_at TEXT
  )`,
  // Redeeming a secure link looks the token's hash up on every open, including from unauthenticated
  // external recipients -- the one hot path here that a table scan would genuinely hurt.
  `CREATE INDEX IF NOT EXISTS mail_secure_link_token ON mail_secure_link (token_hash)`,
  `CREATE INDEX IF NOT EXISTS mail_message_tenant_folder ON mail_message (tenant_id, folder)`,
  `CREATE INDEX IF NOT EXISTS mail_media_message ON mail_media (message_id)`,
];

let schemaReady = false;
const SCHEMA_VERSION = schemaFingerprint(SCHEMA);

/** One version check per cold isolate; the 16 statements only when they changed (shared/migrate.ts). */
export async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await migrateOnce(db, "mail", SCHEMA_VERSION, async () => {
    for (const statement of SCHEMA) await db.prepare(statement).run();
  });
  schemaReady = true;
}

/** Test seam: isolates share module state, so a suite that swaps in a fresh fake D1 needs the
 * next call to re-assert the schema against it. */
export function resetSchemaCacheForTests(): void {
  schemaReady = false;
}

function hydrate(row: MailMessageRow, media: MailMediaRow[]): MailMessage {
  const { to_json, cc_json, bcc_json, envelope_json, ...rest } = row;
  return {
    ...rest,
    to: parseList(to_json),
    cc: parseList(cc_json),
    bcc: parseList(bcc_json),
    envelope: envelope_json ? (JSON.parse(envelope_json) as SealedEnvelope) : null,
    media,
  };
}

function parseList(value: string): string[] {
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === "string") : [];
  } catch {
    return [];
  }
}

export interface SaveMessageInput {
  id?: string;
  tenant_id: string;
  user_id: string;
  folder: MailFolder;
  provider: string;
  from_address: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  body_html?: string | null;
  body_text?: string | null;
  encryption_mode: EncryptionMode;
  sensitivity_label?: string | null;
  envelope?: SealedEnvelope | null;
  conversation_id?: string | null;
  in_reply_to?: string | null;
}

/** Insert-or-replace keyed on id, so the composer's autosave can call it repeatedly for one draft
 * without accumulating rows. `created_at` is preserved across a re-save; `updated_at` is not. */
export async function saveMessage(db: D1Database, input: SaveMessageInput): Promise<MailMessage> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const id = input.id ?? `msg-${crypto.randomUUID()}`;

  const existing = input.id
    ? await db.prepare("SELECT created_at FROM mail_message WHERE id = ? AND tenant_id = ?").bind(id, input.tenant_id).first<{ created_at: string }>()
    : null;

  const row: MailMessageRow = {
    id,
    tenant_id: input.tenant_id,
    user_id: input.user_id,
    folder: input.folder,
    provider: input.provider,
    provider_message_id: null,
    from_address: input.from_address,
    to_json: JSON.stringify(input.to),
    cc_json: JSON.stringify(input.cc ?? []),
    bcc_json: JSON.stringify(input.bcc ?? []),
    subject: input.subject,
    body_html: input.body_html ?? null,
    body_text: input.body_text ?? null,
    encryption_mode: input.encryption_mode,
    sensitivity_label: input.sensitivity_label ?? null,
    envelope_json: input.envelope ? JSON.stringify(input.envelope) : null,
    error: null,
    conversation_id: input.conversation_id ?? null,
    in_reply_to: input.in_reply_to ?? null,
    created_at: existing?.created_at ?? now,
    updated_at: now,
    sent_at: null,
  };

  await db
    .prepare(
      `INSERT OR REPLACE INTO mail_message (
        id, tenant_id, user_id, folder, provider, provider_message_id, from_address,
        to_json, cc_json, bcc_json, subject, body_html, body_text, encryption_mode,
        sensitivity_label, envelope_json, error, conversation_id, in_reply_to,
        created_at, updated_at, sent_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      row.id, row.tenant_id, row.user_id, row.folder, row.provider, row.provider_message_id, row.from_address,
      row.to_json, row.cc_json, row.bcc_json, row.subject, row.body_html, row.body_text, row.encryption_mode,
      row.sensitivity_label, row.envelope_json, row.error, row.conversation_id, row.in_reply_to,
      row.created_at, row.updated_at, row.sent_at
    )
    .run();

  return hydrate(row, await listMedia(db, id));
}

export async function markSent(
  db: D1Database,
  id: string,
  tenant_id: string,
  result: { provider_message_id: string | null }
): Promise<void> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  await db
    .prepare("UPDATE mail_message SET folder = 'sent', sent_at = ?, updated_at = ?, provider_message_id = ?, error = NULL WHERE id = ? AND tenant_id = ?")
    .bind(now, now, result.provider_message_id, id, tenant_id)
    .run();
}

/**
 * A send that failed lands in `failed`, keeping its body and media intact so the composer can
 * reopen it. Deleting it, or silently leaving it in `outbox`, both lose the author's work -- which
 * for an encrypted message is unrecoverable, because we cannot reconstruct the plaintext.
 */
export async function markFailed(db: D1Database, id: string, tenant_id: string, error: string): Promise<void> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  await db
    .prepare("UPDATE mail_message SET folder = 'failed', updated_at = ?, error = ? WHERE id = ? AND tenant_id = ?")
    .bind(now, error.slice(0, 500), id, tenant_id)
    .run();
}

export async function listMessages(
  db: D1Database,
  tenant: string | null,
  folder: MailFolder,
  limit = 100
): Promise<MailMessage[]> {
  await ensureSchema(db);
  const { results } = tenant
    ? await db
        .prepare("SELECT * FROM mail_message WHERE tenant_id = ? AND folder = ? ORDER BY rowid DESC LIMIT ?")
        .bind(tenant, folder, limit)
        .all<MailMessageRow>()
    : await db
        .prepare("SELECT * FROM mail_message WHERE folder = ? ORDER BY rowid DESC LIMIT ?")
        .bind(folder, limit)
        .all<MailMessageRow>();
  // List views render a preview, not the media -- fetching every row's attachments here would be
  // one query per message for something the list does not display.
  return (results ?? []).map((row) => hydrate(row, []));
}

export async function getMessage(db: D1Database, id: string, tenant: string | null): Promise<MailMessage | null> {
  await ensureSchema(db);
  const row = tenant
    ? await db.prepare("SELECT * FROM mail_message WHERE id = ? AND tenant_id = ?").bind(id, tenant).first<MailMessageRow>()
    : await db.prepare("SELECT * FROM mail_message WHERE id = ?").bind(id).first<MailMessageRow>();
  if (!row) return null;
  return hydrate(row, await listMedia(db, id));
}

export async function deleteMessage(db: D1Database, id: string, tenant: string | null): Promise<boolean> {
  await ensureSchema(db);
  const result = tenant
    ? await db.prepare("DELETE FROM mail_message WHERE id = ? AND tenant_id = ?").bind(id, tenant).run()
    : await db.prepare("DELETE FROM mail_message WHERE id = ?").bind(id).run();
  if (!result.meta?.changes) return false;
  await db.prepare("DELETE FROM mail_media WHERE message_id = ?").bind(id).run();
  await db.prepare("DELETE FROM mail_secure_link WHERE message_id = ?").bind(id).run();
  return true;
}

// ---- media -----------------------------------------------------------------------------------

export async function addMedia(db: D1Database, input: Omit<MailMediaRow, "id" | "created_at">): Promise<MailMediaRow> {
  await ensureSchema(db);
  const row: MailMediaRow = { id: `med-${crypto.randomUUID()}`, created_at: new Date().toISOString(), ...input };
  await db
    .prepare(
      `INSERT INTO mail_media (id, message_id, tenant_id, content_id, filename, content_type, size, r2_key, kind, disposition, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(row.id, row.message_id, row.tenant_id, row.content_id, row.filename, row.content_type, row.size, row.r2_key, row.kind, row.disposition, row.created_at)
    .run();
  return row;
}

/**
 * Local messages (drafts, sent, failed) belonging to one mailbox -- the ones sent *from* it. Not
 * tenant-filtered: membership is the authority, and a member from another tenant of a shared
 * mailbox is entitled to its Sent folder. `unassigned` is local mail from an address no mailbox
 * claims, which is where drafts saved before mailboxes existed end up.
 */
export async function listMessagesInScope(
  db: D1Database,
  scope: { kind: "mailbox"; address: string } | { kind: "unassigned" },
  folder: MailFolder,
  limit = 100
): Promise<MailMessage[]> {
  await ensureSchema(db);
  await ensureMailboxSchema(db);
  const { results } =
    scope.kind === "mailbox"
      ? await db
          .prepare("SELECT * FROM mail_message WHERE lower(from_address) = ? AND folder = ? ORDER BY rowid DESC LIMIT ?")
          .bind(scope.address.trim().toLowerCase(), folder, limit)
          .all<MailMessageRow>()
      : await db
          .prepare(
            `SELECT * FROM mail_message msg WHERE folder = ?
             AND NOT EXISTS (SELECT 1 FROM mail_mailbox m WHERE m.address = lower(msg.from_address))
             ORDER BY rowid DESC LIMIT ?`
          )
          .bind(folder, limit)
          .all<MailMessageRow>();
  return (results ?? []).map((row) => hydrate(row, []));
}

/** Drafts / Sent / Failed counts for one mailbox in a single indexed query, for the folder list. */
export async function countMessagesInScope(
  db: D1Database,
  scope: { kind: "mailbox"; address: string } | { kind: "unassigned" }
): Promise<Record<string, number>> {
  await ensureSchema(db);
  await ensureMailboxSchema(db);
  const { results } =
    scope.kind === "mailbox"
      ? await db
          .prepare("SELECT folder, COUNT(*) AS n FROM mail_message WHERE lower(from_address) = ? GROUP BY folder")
          .bind(scope.address.trim().toLowerCase())
          .all<{ folder: string; n: number }>()
      : await db
          .prepare(
            `SELECT folder, COUNT(*) AS n FROM mail_message msg
             WHERE NOT EXISTS (SELECT 1 FROM mail_mailbox m WHERE m.address = lower(msg.from_address))
             GROUP BY folder`
          )
          .all<{ folder: string; n: number }>();
  return Object.fromEntries((results ?? []).map((row) => [row.folder, Number(row.n)]));
}

/** Unscoped lookup. Callers must check the result against the caller's mailboxes before using it. */
export async function getMessageUnscoped(db: D1Database, id: string): Promise<MailMessage | null> {
  return getMessage(db, id, null);
}

/** Every address a mailbox claims, on any backend. */
export async function assignedAddresses(db: D1Database): Promise<Set<string>> {
  await ensureMailboxSchema(db);
  const { results } = await db.prepare("SELECT address FROM mail_mailbox").all<{ address: string }>();
  return new Set((results ?? []).map((row) => row.address.toLowerCase()));
}

export async function listMedia(db: D1Database, message_id: string): Promise<MailMediaRow[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM mail_media WHERE message_id = ? ORDER BY rowid ASC").bind(message_id).all<MailMediaRow>();
  return results ?? [];
}

export async function getMedia(db: D1Database, id: string, tenant: string | null): Promise<MailMediaRow | null> {
  await ensureSchema(db);
  return tenant
    ? db.prepare("SELECT * FROM mail_media WHERE id = ? AND tenant_id = ?").bind(id, tenant).first<MailMediaRow>()
    : db.prepare("SELECT * FROM mail_media WHERE id = ?").bind(id).first<MailMediaRow>();
}

export async function deleteMedia(db: D1Database, id: string, tenant: string | null): Promise<MailMediaRow | null> {
  const existing = await getMedia(db, id, tenant);
  if (!existing) return null;
  await db.prepare("DELETE FROM mail_media WHERE id = ?").bind(id).run();
  return existing;
}

// ---- key ring --------------------------------------------------------------------------------

/**
 * Registering a key for an address that already has one *revokes* the old rather than deleting it.
 * Key rotation has to leave the previous key discoverable: messages already sent are wrapped to it,
 * and a recipient debugging "why can't I open this" needs to see that their key changed.
 */
export async function registerKey(
  db: D1Database,
  input: { tenant_id: string; address: string; algorithm: string; public_key: string; fingerprint: string; created_by: string }
): Promise<MailKeyRow> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  await db
    .prepare("UPDATE mail_key SET revoked_at = ? WHERE tenant_id = ? AND address = ? AND algorithm = ? AND revoked_at IS NULL")
    .bind(now, input.tenant_id, input.address.toLowerCase(), input.algorithm)
    .run();

  const row: MailKeyRow = { id: `key-${crypto.randomUUID()}`, created_at: now, revoked_at: null, ...input, address: input.address.toLowerCase() };
  await db
    .prepare(
      `INSERT INTO mail_key (id, tenant_id, address, algorithm, public_key, fingerprint, created_by, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`
    )
    .bind(row.id, row.tenant_id, row.address, row.algorithm, row.public_key, row.fingerprint, row.created_by, row.created_at)
    .run();
  return row;
}

export async function listKeys(db: D1Database, tenant: string | null): Promise<MailKeyRow[]> {
  await ensureSchema(db);
  const { results } = tenant
    ? await db.prepare("SELECT * FROM mail_key WHERE tenant_id = ? ORDER BY rowid DESC").bind(tenant).all<MailKeyRow>()
    : await db.prepare("SELECT * FROM mail_key ORDER BY rowid DESC").all<MailKeyRow>();
  return results ?? [];
}

/** Active key for one address. The composer calls this per recipient to decide whether it can wrap
 * to a public key or has to fall back to a passcode slot. */
export async function findActiveKey(db: D1Database, tenant: string, address: string, algorithm?: string): Promise<MailKeyRow | null> {
  await ensureSchema(db);
  return algorithm
    ? db
        .prepare("SELECT * FROM mail_key WHERE tenant_id = ? AND address = ? AND algorithm = ? AND revoked_at IS NULL ORDER BY rowid DESC LIMIT 1")
        .bind(tenant, address.toLowerCase(), algorithm)
        .first<MailKeyRow>()
    : db
        .prepare("SELECT * FROM mail_key WHERE tenant_id = ? AND address = ? AND revoked_at IS NULL ORDER BY rowid DESC LIMIT 1")
        .bind(tenant, address.toLowerCase())
        .first<MailKeyRow>();
}

export async function revokeKey(db: D1Database, id: string, tenant: string | null): Promise<boolean> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const result = tenant
    ? await db.prepare("UPDATE mail_key SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL").bind(now, id, tenant).run()
    : await db.prepare("UPDATE mail_key SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now, id).run();
  return Boolean(result.meta?.changes);
}

// ---- secure links ----------------------------------------------------------------------------

export async function createSecureLink(
  db: D1Database,
  input: { message_id: string; tenant_id: string; recipient_address: string; token_hash: string; expires_at: string; max_opens: number }
): Promise<SecureLinkRow> {
  await ensureSchema(db);
  const row: SecureLinkRow = {
    id: `lnk-${crypto.randomUUID()}`,
    opens: 0,
    created_at: new Date().toISOString(),
    last_opened_at: null,
    revoked_at: null,
    ...input,
  };
  await db
    .prepare(
      `INSERT INTO mail_secure_link (id, message_id, tenant_id, recipient_address, token_hash, expires_at, max_opens, opens, created_at, last_opened_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, NULL)`
    )
    .bind(row.id, row.message_id, row.tenant_id, row.recipient_address, row.token_hash, row.expires_at, row.max_opens, row.created_at)
    .run();
  return row;
}

export async function listSecureLinks(db: D1Database, message_id: string): Promise<SecureLinkRow[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM mail_secure_link WHERE message_id = ? ORDER BY rowid ASC").bind(message_id).all<SecureLinkRow>();
  return results ?? [];
}

export async function findSecureLinkByHash(db: D1Database, token_hash: string): Promise<SecureLinkRow | null> {
  await ensureSchema(db);
  return db.prepare("SELECT * FROM mail_secure_link WHERE token_hash = ?").bind(token_hash).first<SecureLinkRow>();
}

/**
 * Increments the open counter, conditionally. The `opens < max_opens` predicate is in the UPDATE's
 * WHERE clause rather than checked in application code first: two simultaneous requests carrying
 * the same link would both pass a read-then-write check and both be served, defeating a
 * one-open-only link. Letting SQLite adjudicate makes exactly one of them win.
 */
export async function recordSecureLinkOpen(db: D1Database, id: string): Promise<boolean> {
  await ensureSchema(db);
  const result = await db
    .prepare("UPDATE mail_secure_link SET opens = opens + 1, last_opened_at = ? WHERE id = ? AND opens < max_opens AND revoked_at IS NULL")
    .bind(new Date().toISOString(), id)
    .run();
  return Boolean(result.meta?.changes);
}

export async function getSecureLink(db: D1Database, id: string): Promise<SecureLinkRow | null> {
  await ensureSchema(db);
  return db.prepare("SELECT * FROM mail_secure_link WHERE id = ?").bind(id).first<SecureLinkRow>();
}

export async function revokeSecureLink(db: D1Database, id: string, tenant: string | null): Promise<boolean> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const result = tenant
    ? await db.prepare("UPDATE mail_secure_link SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL").bind(now, id, tenant).run()
    : await db.prepare("UPDATE mail_secure_link SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now, id).run();
  return Boolean(result.meta?.changes);
}

// ---- mailboxes -------------------------------------------------------------------------------

export type MailboxKindRow = "user" | "shared" | "routing";

export interface MailboxRow {
  id: string;
  tenant_id: string;
  address: string;
  display_name: string;
  kind: MailboxKindRow;
  backend: string;
  provider_id: string | null;
  status: string;
  manual_steps: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

const MAILBOX_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS mail_mailbox (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    address TEXT NOT NULL,
    display_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    backend TEXT NOT NULL,
    provider_id TEXT,
    status TEXT NOT NULL,
    manual_steps TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  // One row per address per tenant. Enforced in the schema rather than by checking first and
  // inserting after: two admins creating the same address concurrently would both pass a
  // read-then-write check, and the second would silently shadow the first.
  `CREATE UNIQUE INDEX IF NOT EXISTS mail_mailbox_address ON mail_mailbox (tenant_id, address)`,
  // Who may open a mailbox, and who may send as it. One member is a personal mailbox; several is a
  // shared one. There is no separate "kind" for that, because the difference is only ever who is
  // on this list -- and a personal mailbox that gains a delegate should not have to change type.
  `CREATE TABLE IF NOT EXISTS mail_mailbox_member (
    mailbox_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    can_send INTEGER NOT NULL DEFAULT 1,
    added_by TEXT NOT NULL,
    added_at TEXT NOT NULL,
    PRIMARY KEY (mailbox_id, user_id)
  )`,
  `CREATE INDEX IF NOT EXISTS mail_mailbox_member_user ON mail_mailbox_member (user_id)`,
];

/**
 * Zone-wide uniqueness. An address, and the upstream rule behind it, belong to the whole domain,
 * not to one tenant -- so these are what make two concurrent creates or adopts across tenants
 * impossible, where a read-then-write check in the route would let both through.
 *
 * Applied separately and tolerated on failure: if a deployment already holds duplicates the index
 * cannot be built, and refusing to serve every mailbox route over it would be worse than running
 * without it. The failure is logged loudly so it is found and cleaned up.
 */
const MAILBOX_ZONE_INDEXES = [
  // An address is unique across *every* row -- not per tenant, not per backend. Mail is filed by
  // address, so membership of one row would otherwise reach another row's mail for the same address
  // (two backends during a cutover, say). `mailboxesForMember` also refuses any address held by more
  // than one row, so authorisation stays correct even where existing duplicates stop this building.
  `CREATE UNIQUE INDEX IF NOT EXISTS mail_mailbox_address_global ON mail_mailbox (address)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS mail_mailbox_backend_address ON mail_mailbox (backend, address)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS mail_mailbox_backend_provider ON mail_mailbox (backend, provider_id) WHERE provider_id IS NOT NULL`,
];

/** Thrown when an insert or update would duplicate an address or upstream rule. */
export class DuplicateMailboxError extends Error {
  constructor() {
    super("that address or rule already has a mailbox");
    this.name = "DuplicateMailboxError";
  }
}

export function isUniqueViolation(error: unknown): boolean {
  return error instanceof Error && /UNIQUE constraint failed/i.test(error.message);
}

let mailboxSchemaReady = false;

export async function ensureMailboxSchema(db: D1Database): Promise<void> {
  if (mailboxSchemaReady) return;
  await ensureSchema(db);
  for (const statement of MAILBOX_SCHEMA) await db.prepare(statement).run();
  for (const statement of MAILBOX_ZONE_INDEXES) {
    try {
      await db.prepare(statement).run();
    } catch (error) {
      // Only existing duplicate rows are tolerated. Anything else -- a transient D1 error, bad
      // SQL -- is re-thrown so the schema is retried on the next request instead of this isolate
      // quietly serving for its whole life without the race protection.
      if (!isUniqueViolation(error)) throw error;
      console.error("mail_mailbox: zone-wide unique index not created -- duplicate rows exist and must be cleaned up:", error);
    }
  }
  mailboxSchemaReady = true;
}

export function resetMailboxSchemaCacheForTests(): void {
  mailboxSchemaReady = false;
}

export async function createMailbox(
  db: D1Database,
  input: {
    tenant_id: string;
    address: string;
    display_name: string;
    kind: MailboxKindRow;
    backend: string;
    provider_id: string | null;
    status: string;
    manual_steps: string[];
    created_by: string;
  }
): Promise<MailboxRow> {
  await ensureMailboxSchema(db);
  const now = new Date().toISOString();
  const row: MailboxRow = {
    id: `mbx-${crypto.randomUUID()}`,
    created_at: now,
    updated_at: now,
    ...input,
    address: input.address.toLowerCase(),
    manual_steps: input.manual_steps.length ? JSON.stringify(input.manual_steps) : null,
  };
  try {
    await db
      .prepare(
        `INSERT INTO mail_mailbox (id, tenant_id, address, display_name, kind, backend, provider_id, status, manual_steps, created_by, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(row.id, row.tenant_id, row.address, row.display_name, row.kind, row.backend, row.provider_id, row.status, row.manual_steps, row.created_by, row.created_at, row.updated_at)
      .run();
  } catch (error) {
    if (isUniqueViolation(error)) throw new DuplicateMailboxError();
    throw error;
  }
  return row;
}

/**
 * Records the backend's outcome on a mailbox reserved before provisioning. Only lands on a row
 * that is still `provisioning`: returns false when the reservation is gone (deleted while the
 * backend call was in flight), so the caller can roll back what it just created upstream instead
 * of leaving it orphaned.
 */
export async function completeMailbox(
  db: D1Database,
  id: string,
  outcome: { provider_id: string | null; status: string; manual_steps: string[] }
): Promise<boolean> {
  await ensureMailboxSchema(db);
  const manual = outcome.manual_steps.length ? JSON.stringify(outcome.manual_steps) : null;
  try {
    const result = await db
      .prepare("UPDATE mail_mailbox SET provider_id = ?, status = ?, manual_steps = ?, updated_at = ? WHERE id = ? AND status = 'provisioning'")
      .bind(outcome.provider_id, outcome.status, manual, new Date().toISOString(), id)
      .run();
    return Boolean(result.meta?.changes);
  } catch (error) {
    if (isUniqueViolation(error)) throw new DuplicateMailboxError();
    throw error;
  }
}

/** A reservation younger than this may still have its backend call in flight. */
export const PROVISIONING_GRACE_MS = 5 * 60_000;

export function isInFlight(row: Pick<MailboxRow, "status" | "updated_at">, now = Date.now()): boolean {
  return row.status === "provisioning" && now - Date.parse(row.updated_at) < PROVISIONING_GRACE_MS;
}

export async function listMailboxes(db: D1Database, tenant: string | null): Promise<MailboxRow[]> {
  await ensureMailboxSchema(db);
  const { results } = tenant
    ? await db.prepare("SELECT * FROM mail_mailbox WHERE tenant_id = ? ORDER BY rowid DESC").bind(tenant).all<MailboxRow>()
    : await db.prepare("SELECT * FROM mail_mailbox ORDER BY rowid DESC").all<MailboxRow>();
  return results ?? [];
}

export async function getMailbox(db: D1Database, id: string, tenant: string | null): Promise<MailboxRow | null> {
  await ensureMailboxSchema(db);
  return tenant
    ? db.prepare("SELECT * FROM mail_mailbox WHERE id = ? AND tenant_id = ?").bind(id, tenant).first<MailboxRow>()
    : db.prepare("SELECT * FROM mail_mailbox WHERE id = ?").bind(id).first<MailboxRow>();
}

/**
 * Address and provider id of every mailbox on one backend, across all tenants. Deliberately
 * unscoped, for the same reason as `managedProviderIds`: a routing address is zone-wide, so a
 * duplicate check scoped to one tenant would let a second tenant claim an address already in use.
 */
export async function allMailboxAddresses(db: D1Database, _backend?: string): Promise<{ address: string; provider_id: string | null }[]> {
  // Every backend, not just the active one: an address is unique across all rows (see
  // mail_mailbox_address_global), so a duplicate check must see all of them.
  await ensureMailboxSchema(db);
  const { results } = await db
    .prepare("SELECT address, provider_id FROM mail_mailbox")
    .all<{ address: string; provider_id: string | null }>();
  return results ?? [];
}

/**
 * Every provider id a mailbox points at on one backend, across all tenants. Deliberately unscoped:
 * an upstream routing rule is zone-wide, so whether it is already managed cannot depend on which
 * tenant is asking. Only ids leave this function, never another tenant's rows.
 */
export async function managedProviderIds(db: D1Database, backend: string): Promise<Set<string>> {
  await ensureMailboxSchema(db);
  const { results } = await db
    .prepare("SELECT provider_id FROM mail_mailbox WHERE backend = ? AND provider_id IS NOT NULL")
    .bind(backend)
    .all<{ provider_id: string }>();
  return new Set((results ?? []).map((row) => row.provider_id));
}

/** Used to confirm a `pending_manual` mailbox once the admin has run the PowerShell it was given. */
export async function setMailboxStatus(db: D1Database, id: string, tenant: string | null, status: string): Promise<boolean> {
  await ensureMailboxSchema(db);
  const now = new Date().toISOString();
  const result = tenant
    ? await db.prepare("UPDATE mail_mailbox SET status = ?, updated_at = ? WHERE id = ? AND tenant_id = ?").bind(status, now, id, tenant).run()
    : await db.prepare("UPDATE mail_mailbox SET status = ?, updated_at = ? WHERE id = ?").bind(status, now, id).run();
  return Boolean(result.meta?.changes);
}

export async function deleteMailbox(db: D1Database, id: string, tenant: string | null): Promise<boolean> {
  await ensureMailboxSchema(db);
  const result = tenant
    ? await db.prepare("DELETE FROM mail_mailbox WHERE id = ? AND tenant_id = ?").bind(id, tenant).run()
    : await db.prepare("DELETE FROM mail_mailbox WHERE id = ?").bind(id).run();
  const deleted = Boolean(result.meta?.changes);
  // Memberships go with the mailbox. Left behind, they would silently re-grant access to whatever
  // mailbox is next created on the same id -- ids are UUIDs, so not in practice, but a dangling
  // grant is the wrong thing to leave lying around on principle.
  if (deleted) await db.prepare("DELETE FROM mail_mailbox_member WHERE mailbox_id = ?").bind(id).run();
  return deleted;
}

// ---- mailbox membership ----------------------------------------------------------------------

export interface MailboxMember {
  mailbox_id: string;
  user_id: string;
  can_send: boolean;
  added_by: string;
  added_at: string;
}

/** A mailbox as one member sees it: the mailbox plus what this member may do with it. */
export interface MemberMailbox extends MailboxRow {
  can_send: boolean;
}

/** Statuses whose mailbox exists enough to read. `provisioning` and `failed` do not. */
export const READABLE_MAILBOX_STATUSES = ["active", "pending_manual"] as const;

export async function listMembers(db: D1Database, mailboxId: string): Promise<MailboxMember[]> {
  await ensureMailboxSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM mail_mailbox_member WHERE mailbox_id = ? ORDER BY added_at ASC")
    .bind(mailboxId)
    .all<Omit<MailboxMember, "can_send"> & { can_send: number }>();
  return (results ?? []).map((row) => ({ ...row, can_send: Boolean(row.can_send) }));
}

/** Every member of every mailbox, for the admin page's one round trip. */
export async function listAllMembers(db: D1Database): Promise<MailboxMember[]> {
  await ensureMailboxSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM mail_mailbox_member ORDER BY added_at ASC")
    .all<Omit<MailboxMember, "can_send"> & { can_send: number }>();
  return (results ?? []).map((row) => ({ ...row, can_send: Boolean(row.can_send) }));
}

/** Adds a member, or updates their send right if they already are one. */
export async function setMember(
  db: D1Database,
  input: { mailbox_id: string; user_id: string; can_send: boolean; added_by: string }
): Promise<MailboxMember> {
  await ensureMailboxSchema(db);
  const added_at = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO mail_mailbox_member (mailbox_id, user_id, can_send, added_by, added_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (mailbox_id, user_id) DO UPDATE SET can_send = excluded.can_send`
    )
    .bind(input.mailbox_id, input.user_id, input.can_send ? 1 : 0, input.added_by, added_at)
    .run();
  return { ...input, added_at };
}

export async function removeMember(db: D1Database, mailboxId: string, userId: string): Promise<boolean> {
  await ensureMailboxSchema(db);
  const result = await db.prepare("DELETE FROM mail_mailbox_member WHERE mailbox_id = ? AND user_id = ?").bind(mailboxId, userId).run();
  return Boolean(result.meta?.changes);
}

/** The readable mailboxes one user is a member of, with their send right on each. */
export async function mailboxesForMember(db: D1Database, userId: string): Promise<MemberMailbox[]> {
  await ensureMailboxSchema(db);
  const { results } = await db
    .prepare(
      `SELECT m.*, mm.can_send AS member_can_send FROM mail_mailbox m
       JOIN mail_mailbox_member mm ON mm.mailbox_id = m.id
       WHERE mm.user_id = ? AND m.status IN (${READABLE_MAILBOX_STATUSES.map(() => "?").join(", ")})
         -- Fail closed on an ambiguous address: if two rows claim it, neither grants access to it.
         AND NOT EXISTS (SELECT 1 FROM mail_mailbox o WHERE o.address = m.address AND o.id <> m.id)
       ORDER BY m.address ASC`
    )
    .bind(userId, ...READABLE_MAILBOX_STATUSES)
    .all<MailboxRow & { member_can_send: number }>();
  return (results ?? []).map(({ member_can_send, ...row }) => ({ ...row, can_send: Boolean(member_can_send) }));
}
