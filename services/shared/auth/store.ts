import { scrubSetupSettings } from "./setup-vault";
import { migrateOnce, schemaFingerprint } from "../migrate";
export class AuthStoreError extends Error {}

export type UserStatus = "active" | "pending" | "disabled";

export interface Tenant {
  id: string;
  name: string;
  created_at: string;
}

export interface User {
  id: string;
  tenant_id: string;
  email: string;
  password_hash: string;
  roles: string[];
  status: UserStatus;
  requested_role: string | null;
  approved_at: string | null;
  approved_by: string | null;
  created_at: string;
  /** Set (pending) as soon as POST /mfa/enroll generates a secret, before the user has proven
   * they can produce a valid code -- MFA isn't actually required at login until mfa_enabled_at is
   * also set. Never sent to the client directly; routes must derive a boolean (see publicUser()
   * in index.ts) the same way password_hash never leaves this layer as itself either. */
  mfa_secret: string | null;
  /** Null until POST /mfa/confirm succeeds. Presence (not mfa_secret's) is what POST /login
   * checks to decide whether a password alone is enough. */
  mfa_enabled_at: string | null;
  /** Set on accounts created after MFA became mandatory for new users (self-service signup and
   * manager invites). Until mfa_enabled_at is also set, POST /login issues only an enrollment
   * token, never a session, and MFA can't be turned off again. Existing accounts are unaffected. */
  mfa_required: boolean;
  /** Set on self-service signups (POST /signup, POST /signup/spyshield). While true, POST /login
   * refuses to sign the account in until the address is proved with the emailed link (or a
   * password reset link, which proves the same inbox). Existing and invited accounts default to
   * false, the same opt-in shape as mfa_required, so turning this on changed nobody already here. */
  email_verify_required: boolean;
  email_verified_at: string | null;
}

export interface MfaRecoveryCode {
  id: string;
  user_id: string;
  code_hash: string;
  used_at: string | null;
  created_at: string;
}

export interface Session {
  signed_token?: string | null;
  id: string;
  user_id: string;
  tenant_id: string;
  roles: string[];
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface ApiKey {
  id: string;
  tenant_id: string;
  key_hash: string;
  label: string;
  roles: string[];
  created_at: string;
  revoked_at: string | null;
  /** The user who minted this key. Null only for keys created before ownership was tracked --
   * without it, "disable this user and revoke their keys" cannot be expressed at all. */
  created_by_user_id: string | null;
  /** Concrete `"<surface>:<action>"` grants (see Grant in permissions.ts). Null means "not
   * scoped" -- a legacy key, whose reach falls back to its stored `roles`. */
  scopes: string[] | null;
  /** Null means never expires; that has to be asked for explicitly at creation. */
  expires_at: string | null;
  last_used_at: string | null;
}

export interface LoginAttempt {
  email: string;
  failed_count: number;
  locked_until: string | null;
  updated_at: string;
}

export interface PasswordResetToken {
  id: string;
  user_id: string;
  token_hash: string;
  created_at: string;
  expires_at: string;
  used_at: string | null;
}

export interface TenantSettings {
  tenant_id: string;
  settings: Record<string, unknown>;
  updated_at: string;
  updated_by: string;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, roles TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
    requested_role TEXT, approved_at TEXT, approved_by TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, roles TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL, roles TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS login_attempts (
    email TEXT PRIMARY KEY, failed_count INTEGER NOT NULL, locked_until TEXT, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)`,
  // Same shape and lifecycle as password_reset_tokens: only the SHA-256 of the emailed token is
  // stored, a new token voids the older one, and a token is claimed by a conditional UPDATE.
  `CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS setup_credentials (
    tenant_id TEXT NOT NULL, owner TEXT NOT NULL, provider TEXT NOT NULL, envelope TEXT NOT NULL,
    PRIMARY KEY (tenant_id, owner, provider))`,
  `CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY, settings TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE,
    used_at TEXT, created_at TEXT NOT NULL)`,
  // Deliberately records which settings keys changed, never their values.
  `CREATE TABLE IF NOT EXISTS settings_audit (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor_user_id TEXT NOT NULL,
    actor_tenant_id TEXT NOT NULL, cross_tenant INTEGER NOT NULL,
    changed_keys TEXT NOT NULL, ts TEXT NOT NULL)`,
  // One row per deleted workspace, written in the same batch that removes it. It is the record of
  // the deletion itself (who, when, how many accounts) and the work queue for the services that
  // hold tenant-scoped product data in their own D1 databases (secops-api, council-api,
  // automations-api, the SecOps portal Worker): each purges its rows for tenant_id and the
  // operator stamps downstream_purged_at. No email or name of any deleted user is kept here.
  `CREATE TABLE IF NOT EXISTS tenant_deletions (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, tenant_name TEXT NOT NULL, user_count INTEGER NOT NULL,
    actor_user_id TEXT NOT NULL, actor_tenant_id TEXT NOT NULL, deleted_at TEXT NOT NULL,
    downstream_purged_at TEXT)`,
];

let schemaReady = false;
// The in-flight migration, shared by every caller that arrives before it finishes. Callers can run
// concurrently (the auth middleware reads the session and the user together), and two migrations
// racing on a cold isolate could both see a missing column and both ALTER it, failing one with a
// duplicate-column error. One shared promise means the migration runs once per isolate.
let schemaInit: Promise<void> | null = null;

/** Test seam: suites that swap in a fresh fake D1 need the next call to run the migration again. */
export function resetAuthSchemaForTests(): void {
  schemaReady = false;
  schemaInit = null;
}

async function ensureColumn(db: D1Database, table: string, column: string, ddl: string): Promise<void> {
  const { results } = await db.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
  if ((results ?? []).some((row) => row.name === column)) return;
  await db.prepare(ddl).run();
}

export async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  if (!schemaInit) {
    schemaInit = migrate(db).then(
      () => {
        schemaReady = true;
      },
      (error: unknown) => {
        schemaInit = null; // let the next request retry rather than caching the failure
        throw error;
      }
    );
  }
  return schemaInit;
}

/** Columns added after their table first shipped: [table, column, ALTER]. */
const ADDED_COLUMNS: [string, string, string][] = [
  ["sessions", "signed_token", "ALTER TABLE sessions ADD COLUMN signed_token TEXT"],
  ["users", "status", "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'"],
  ["users", "requested_role", "ALTER TABLE users ADD COLUMN requested_role TEXT"],
  ["users", "approved_at", "ALTER TABLE users ADD COLUMN approved_at TEXT"],
  ["users", "approved_by", "ALTER TABLE users ADD COLUMN approved_by TEXT"],
  ["users", "mfa_secret", "ALTER TABLE users ADD COLUMN mfa_secret TEXT"],
  ["users", "mfa_enabled_at", "ALTER TABLE users ADD COLUMN mfa_enabled_at TEXT"],
  ["users", "mfa_required", "ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0"],
  ["users", "mfa_last_counter", "ALTER TABLE users ADD COLUMN mfa_last_counter INTEGER"],
  ["users", "email_verify_required", "ALTER TABLE users ADD COLUMN email_verify_required INTEGER NOT NULL DEFAULT 0"],
  ["users", "email_verified_at", "ALTER TABLE users ADD COLUMN email_verified_at TEXT"],
  ["api_keys", "created_by_user_id", "ALTER TABLE api_keys ADD COLUMN created_by_user_id TEXT"],
  ["api_keys", "scopes", "ALTER TABLE api_keys ADD COLUMN scopes TEXT"],
  ["api_keys", "expires_at", "ALTER TABLE api_keys ADD COLUMN expires_at TEXT"],
  ["api_keys", "last_used_at", "ALTER TABLE api_keys ADD COLUMN last_used_at TEXT"],
];

const SCHEMA_VERSION = schemaFingerprint([...SCHEMA, ...ADDED_COLUMNS.map(([, , ddl]) => ddl)]);

/** One version check per cold isolate; the full migration only when the schema text changed. See shared/migrate.ts. */
function migrate(db: D1Database): Promise<void> {
  return migrateOnce(db, "auth", SCHEMA_VERSION, async () => {
    for (const stmt of SCHEMA) await db.prepare(stmt).run();
    for (const [table, column, ddl] of ADDED_COLUMNS) await ensureColumn(db, table, column, ddl);
  });
}

type TenantRow = { id: string; name: string; created_at: string };
type UserRow = {
  id: string;
  tenant_id: string;
  email: string;
  password_hash: string;
  roles: string;
  status?: string | null;
  requested_role?: string | null;
  approved_at?: string | null;
  approved_by?: string | null;
  created_at: string;
  mfa_secret?: string | null;
  mfa_enabled_at?: string | null;
  mfa_required?: number | null;
  email_verify_required?: number | null;
  email_verified_at?: string | null;
};
type MfaRecoveryCodeRow = { id: string; user_id: string; code_hash: string; used_at: string | null; created_at: string };
type SessionRow = { signed_token?: string | null; id: string; user_id: string; tenant_id: string; roles: string; created_at: string; expires_at: string; revoked_at: string | null };
type ApiKeyRow = {
  id: string;
  tenant_id: string;
  key_hash: string;
  label: string;
  roles: string;
  created_at: string;
  revoked_at: string | null;
  created_by_user_id?: string | null;
  scopes?: string | null;
  expires_at?: string | null;
  last_used_at?: string | null;
};

function parseApiKey(row: ApiKeyRow): ApiKey {
  return {
    ...row,
    roles: JSON.parse(row.roles),
    created_by_user_id: row.created_by_user_id ?? null,
    scopes: row.scopes ? (JSON.parse(row.scopes) as string[]) : null,
    expires_at: row.expires_at ?? null,
    last_used_at: row.last_used_at ?? null,
  };
}
type LoginAttemptRow = { email: string; failed_count: number; locked_until: string | null; updated_at: string };
type PasswordResetTokenRow = { id: string; user_id: string; token_hash: string; created_at: string; expires_at: string; used_at: string | null };
type TenantSettingsRow = { tenant_id: string; settings: string; updated_at: string; updated_by: string };

function parseStatus(value: string | null | undefined): UserStatus {
  return value === "pending" || value === "disabled" ? value : "active";
}

function parseUser(row: UserRow): User {
  return {
    ...row,
    roles: JSON.parse(row.roles),
    status: parseStatus(row.status),
    requested_role: row.requested_role ?? null,
    approved_at: row.approved_at ?? null,
    approved_by: row.approved_by ?? null,
    mfa_secret: row.mfa_secret ?? null,
    mfa_enabled_at: row.mfa_enabled_at ?? null,
    mfa_required: Boolean(row.mfa_required),
    email_verify_required: Boolean(row.email_verify_required),
    email_verified_at: row.email_verified_at ?? null,
  };
}

function parseTenantSettings(row: TenantSettingsRow): TenantSettings {
  return { ...row, settings: JSON.parse(row.settings) as Record<string, unknown> };
}

export async function createTenant(db: D1Database, name: string): Promise<Tenant> {
  await ensureSchema(db);
  const tenant: Tenant = { id: crypto.randomUUID(), name, created_at: new Date().toISOString() };
  await db.prepare("INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)").bind(tenant.id, tenant.name, tenant.created_at).run();
  return tenant;
}

/** Every tenant with how many accounts belong to it. The count is the point: an empty tenant is
 * invisible in a user list, which is how 14 orphans went unnoticed until 2026-08-11. */
export async function listTenantsWithUserCounts(db: D1Database): Promise<Array<Tenant & { user_count: number }>> {
  await ensureSchema(db);
  const { results } = await db
    .prepare(
      "SELECT t.id, t.name, t.created_at, COUNT(u.id) AS user_count FROM tenants t LEFT JOIN users u ON u.tenant_id = t.id GROUP BY t.id, t.name, t.created_at ORDER BY t.created_at DESC"
    )
    .all<TenantRow & { user_count: number }>();
  return (results ?? []).map((row) => ({ ...row, user_count: Number(row.user_count) }));
}

export async function renameTenant(db: D1Database, id: string, name: string): Promise<Tenant | null> {
  await ensureSchema(db);
  await db.prepare("UPDATE tenants SET name = ? WHERE id = ?").bind(name, id).run();
  return getTenantById(db, id);
}

/** Compensating delete for a tenant that was created but never got its first user -- see the
 * rollback in POST /signup. Deliberately refuses to delete a tenant that has any members, so a
 * mistaken call can't take a live workspace with it; returns whether a row was actually removed. */
export async function deleteEmptyTenant(db: D1Database, id: string): Promise<boolean> {
  await ensureSchema(db);
  const result = await db
    .prepare("DELETE FROM tenants WHERE id = ? AND NOT EXISTS (SELECT 1 FROM users WHERE tenant_id = ?)")
    .bind(id, id)
    .run();
  return (result.meta?.changes ?? 0) > 0;
}

/**
 * Self-service account deletion (UK GDPR Art. 17; also a Google Play requirement for any app that
 * lets people create an account). Removes the user and everything that authenticates as them:
 * sessions, API keys they minted, password-reset tokens, MFA recovery codes. Their tenant goes too
 * when they were its only member. settings_audit rows are kept -- they record who changed a
 * workspace setting and when, and hold only the opaque user id, not personal data.
 *
 * Refuses (returns "tenant_has_members") when the user still manages a workspace other people
 * use: deleting them would orphan that workspace's administration.
 */
export async function deleteUserAccount(
  db: D1Database,
  userId: string
): Promise<"deleted" | "not_found" | "tenant_has_members"> {
  await ensureSchema(db);
  const user = await db.prepare("SELECT id, tenant_id, roles FROM users WHERE id = ?").bind(userId).first<{ id: string; tenant_id: string; roles: string }>();
  if (!user) return "not_found";
  const others = await db.prepare("SELECT COUNT(*) AS n FROM users WHERE tenant_id = ? AND id != ?").bind(user.tenant_id, userId).first<{ n: number }>();
  const roles: string[] = JSON.parse(user.roles);
  if ((others?.n ?? 0) > 0 && roles.some((r) => r === "admin" || r === "tenant_admin")) return "tenant_has_members";

  await purgeUser(db, userId);
  await deleteEmptyTenant(db, user.tenant_id);
  return "deleted";
}

/** Every login_attempts key derived from a user: the login lockout and the reset/invite limiters
 * (all keyed by normalised email), the per-manager invite budget and the destructive-action
 * re-auth budget (keyed by user id). Emails are personal data, so none of these may outlive the
 * account. Keep in step with the key namespaces in services/auth-api/src/index.ts. */
export function loginAttemptKeysFor(user: { id: string; email: string }): string[] {
  const email = user.email.trim().toLowerCase();
  return [email, `reset:${email}`, `invite:${email}`, `invite-by:${user.id}`, `reauth:${user.id}`, `mail-key-approval:${user.id}`, `verify:${email}`, `signup-mailbox:${signupMailbox(email)}`];
}

/** The inbox an address really delivers to, for the per-mailbox signup budget: lower-cased, no
 * `+tag`, and Gmail's ignored dots removed (googlemail.com is gmail.com). One definition, used by
 * auth-api's signup gate and by the deletion purge above. */
export function signupMailbox(raw: string): string {
  const address = raw.trim().toLowerCase();
  const at = address.lastIndexOf("@");
  let local = address.slice(0, at).split("+")[0];
  let domain = address.slice(at + 1).replace(/\.$/, "");
  if (domain === "googlemail.com") domain = "gmail.com";
  if (domain === "gmail.com") local = local.replace(/\./g, "");
  return `${local}@${domain}`;
}

/** `DELETE FROM login_attempts WHERE email IN (…)` in chunks that stay well under D1's 100 bound
 * parameters per statement (leaving room for a guard's binds), so a large workspace costs a few
 * statements rather than one per key. */
function chunkedKeyDeletes(keys: string[], build: (sql: string, keys: string[]) => D1PreparedStatement): D1PreparedStatement[] {
  const out: D1PreparedStatement[] = [];
  for (let i = 0; i < keys.length; i += 90) {
    const chunk = keys.slice(i, i + 90);
    out.push(build(`DELETE FROM login_attempts WHERE email IN (${chunk.map(() => "?").join(", ")})`, chunk));
  }
  return out;
}

/** Guard appended to each statement of a managed-user delete: the target must still be in the
 * expected tenant and, unless the caller may touch platform admins, must still not be one. Part of
 * every statement rather than checked beforehand, so a role or tenant change landing between the
 * route's authorisation and the delete makes the whole delete a no-op instead of bypassing it. */
const MANAGED_USER_GUARD = `AND EXISTS (SELECT 1 FROM users WHERE id = ? AND tenant_id = ? AND (? = 1 OR roles NOT LIKE '%"admin"%'))`;

/** Everything that authenticates as one user, then the user row itself, as one batch. Shared by
 * self-service deletion and a manager removing someone, so the two can't drift on which tables
 * count. With `guard`, every statement is conditional on MANAGED_USER_GUARD; returns whether the
 * user row was removed. */
async function purgeUser(
  db: D1Database,
  userId: string,
  guard?: { tenant_id: string; allowPlatformAdmin: boolean }
): Promise<boolean> {
  const user = await db.prepare("SELECT id, email FROM users WHERE id = ?").bind(userId).first<{ id: string; email: string }>();
  if (!user) return false;
  const tail = guard ? ` ${MANAGED_USER_GUARD}` : "";
  const guardBinds = guard ? [userId, guard.tenant_id, guard.allowPlatformAdmin ? 1 : 0] : [];
  const stmt = (sql: string, ...binds: unknown[]) => db.prepare(sql + tail).bind(...binds, ...guardBinds);
  const statements = [
    stmt("DELETE FROM sessions WHERE user_id = ?", userId),
    stmt("DELETE FROM api_keys WHERE created_by_user_id = ?", userId),
    stmt("DELETE FROM setup_credentials WHERE owner = ?", userId),
    stmt("DELETE FROM password_reset_tokens WHERE user_id = ?", userId),
    stmt("DELETE FROM email_verification_tokens WHERE user_id = ?", userId),
    stmt("DELETE FROM mfa_recovery_codes WHERE user_id = ?", userId),
    ...chunkedKeyDeletes(loginAttemptKeysFor(user), (sql, keys) => stmt(sql, ...keys)),
    // Last: once this row is gone the guard is false, so it must not precede anything it protects.
    stmt("DELETE FROM users WHERE id = ?", userId),
  ];
  const results = await db.batch(statements);
  return ((results[results.length - 1] as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
}

/**
 * A user manager permanently removing someone from a workspace. Unlike self-service deletion there
 * is no "you still manage people" refusal: the caller is itself an active manager of that tenant
 * (or a platform admin), so the workspace is never left without anyone to run it.
 *
 * The route authorises against a snapshot (tenant scope, the platform-admin ceiling, not
 * yourself); `guard` re-asserts the first two inside the delete itself. Returns false when the
 * user is gone or no longer matches the guard -- nothing was deleted. The tenant is removed too if
 * this was its last member (an unapproved self-signup's own workspace).
 */
export async function deleteManagedUser(
  db: D1Database,
  userId: string,
  guard: { tenant_id: string; allowPlatformAdmin: boolean }
): Promise<boolean> {
  await ensureSchema(db);
  if (!(await purgeUser(db, userId, guard))) return false;
  await deleteEmptyTenant(db, guard.tenant_id);
  return true;
}

export interface TenantDeletion {
  id: string;
  tenant_id: string;
  tenant_name: string;
  user_count: number;
  actor_user_id: string;
  actor_tenant_id: string;
  deleted_at: string;
  downstream_purged_at: string | null;
}

/** Appended to every statement of a workspace delete: the batch is a no-op while any member is a
 * platform admin. Inside the batch rather than read beforehand, so a promotion that lands after
 * the route's checks still stops the delete. */
const NO_PLATFORM_ADMIN_GUARD = `AND NOT EXISTS (SELECT 1 FROM users WHERE tenant_id = ? AND roles LIKE '%"admin"%')`;

/**
 * Deletes a whole workspace: every member, every credential that authenticates into it (sessions,
 * API keys, reset/invite tokens, MFA recovery codes, rate-limit rows), its settings (which hold
 * BYOK and Torq secrets), and the tenant row -- all in one D1 batch, so a failure part-way leaves
 * nothing half-deleted and nobody can be invited in between the member delete and the tenant
 * delete. settings_audit is kept: it is the change history, and holds only opaque ids.
 *
 * The tenant_deletions tombstone is the batch's *first* statement and is only written while the
 * tenant exists and holds no platform admin; every delete after it carries the same admin guard.
 * So its row count is the outcome: written means the workspace went, not written means nothing did
 * (and a second concurrent delete of the same tenant can't write a duplicate tombstone).
 *
 * Product data in other services' databases is keyed by this tenant_id and becomes unreachable the
 * moment the batch commits (no session or key can resolve to it again, and tenant ids are random
 * and never reused); the tombstone is what drives purging it.
 */
export async function deleteTenantCascade(
  db: D1Database,
  tenantId: string,
  actor: { user_id: string; tenant_id: string }
): Promise<{ outcome: "deleted"; deletion: TenantDeletion } | { outcome: "not_found" | "has_platform_admin" }> {
  await ensureSchema(db);
  // Only used for the email-keyed rate-limit rows; a member invited after this read still loses
  // their account and credentials below, just not a lockout row they can't have accumulated yet.
  const { results } = await db.prepare("SELECT id, email FROM users WHERE tenant_id = ?").bind(tenantId).all<{ id: string; email: string }>();
  const deletionId = crypto.randomUUID();
  const deletedAt = new Date().toISOString();
  const guarded = (sql: string, ...binds: unknown[]) => db.prepare(`${sql} ${NO_PLATFORM_ADMIN_GUARD}`).bind(...binds, tenantId);
  const members = "(SELECT id FROM users WHERE tenant_id = ?)";
  const batch = await db.batch([
    db
      .prepare(
        "INSERT INTO tenant_deletions (id, tenant_id, tenant_name, user_count, actor_user_id, actor_tenant_id, deleted_at, downstream_purged_at) " +
          `SELECT ?, id, name, (SELECT COUNT(*) FROM users WHERE tenant_id = ?), ?, ?, ?, NULL FROM tenants WHERE id = ? ${NO_PLATFORM_ADMIN_GUARD}`
      )
      .bind(deletionId, tenantId, actor.user_id, actor.tenant_id, deletedAt, tenantId, tenantId),
    guarded(`DELETE FROM password_reset_tokens WHERE user_id IN ${members}`, tenantId),
    guarded(`DELETE FROM email_verification_tokens WHERE user_id IN ${members}`, tenantId),
    guarded(`DELETE FROM mfa_recovery_codes WHERE user_id IN ${members}`, tenantId),
    guarded("DELETE FROM sessions WHERE tenant_id = ?", tenantId),
    guarded("DELETE FROM api_keys WHERE tenant_id = ?", tenantId),
    guarded("DELETE FROM tenant_settings WHERE tenant_id = ?", tenantId),
    guarded("DELETE FROM setup_credentials WHERE tenant_id = ?", tenantId),
    ...chunkedKeyDeletes((results ?? []).flatMap(loginAttemptKeysFor), (sql, keys) => guarded(sql, ...keys)),
    guarded("DELETE FROM users WHERE tenant_id = ?", tenantId),
    guarded("DELETE FROM tenants WHERE id = ?", tenantId),
  ]);
  if (((batch[0] as { meta?: { changes?: number } }).meta?.changes ?? 0) === 0) {
    return { outcome: (await getTenantById(db, tenantId)) ? "has_platform_admin" : "not_found" };
  }
  const deletion = await db.prepare("SELECT * FROM tenant_deletions WHERE id = ?").bind(deletionId).first<TenantDeletion>();
  return { outcome: "deleted", deletion: deletion! };
}

/** The purge queue. Pending rows only by default, oldest first and uncapped, so outstanding work
 * can never scroll out of view behind newer or already-purged deletions. */
export async function listTenantDeletions(db: D1Database, opts: { includePurged?: boolean } = {}): Promise<TenantDeletion[]> {
  await ensureSchema(db);
  const sql = opts.includePurged
    ? "SELECT * FROM tenant_deletions ORDER BY deleted_at ASC"
    : "SELECT * FROM tenant_deletions WHERE downstream_purged_at IS NULL ORDER BY deleted_at ASC";
  const { results } = await db.prepare(sql).all<TenantDeletion>();
  return results ?? [];
}

/** Stamped by the operator once every downstream service has purged its rows for this tenant. */
export async function markTenantDeletionPurged(db: D1Database, id: string): Promise<TenantDeletion | null> {
  await ensureSchema(db);
  await db.prepare("UPDATE tenant_deletions SET downstream_purged_at = ? WHERE id = ? AND downstream_purged_at IS NULL").bind(new Date().toISOString(), id).run();
  return (await db.prepare("SELECT * FROM tenant_deletions WHERE id = ?").bind(id).first<TenantDeletion>()) ?? null;
}

export async function getTenantById(db: D1Database, id: string): Promise<Tenant | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM tenants WHERE id = ?").bind(id).first<TenantRow>();
  return row ?? null;
}

export async function createUser(
  db: D1Database,
  input: {
    tenant_id: string;
    email: string;
    password_hash: string;
    roles: string[];
    status?: UserStatus;
    requested_role?: string | null;
    approved_by?: string | null;
    approved_at?: string | null;
    mfa_required?: boolean;
    email_verify_required?: boolean;
  }
): Promise<User> {
  await ensureSchema(db);
  const existing = await db.prepare("SELECT id FROM users WHERE email = ?").bind(input.email).first<{ id: string }>();
  if (existing) throw new AuthStoreError("email already registered");
  const status = input.status ?? "active";
  const user: User = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    email: input.email,
    password_hash: input.password_hash,
    roles: input.roles,
    status,
    requested_role: input.requested_role ?? null,
    approved_at: input.approved_at ?? (status === "active" ? new Date().toISOString() : null),
    approved_by: input.approved_by ?? null,
    created_at: new Date().toISOString(),
    mfa_secret: null,
    mfa_enabled_at: null,
    mfa_required: input.mfa_required ?? false,
    email_verify_required: input.email_verify_required ?? false,
    email_verified_at: null,
  };
  // mfa_required and email_verify_required are deliberately the last columns, so positional test
  // fakes that predate them keep reading the earlier binds unchanged.
  await db
    .prepare(
      "INSERT INTO users (id, tenant_id, email, password_hash, roles, status, requested_role, approved_at, approved_by, created_at, mfa_required, email_verify_required) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(
      user.id,
      user.tenant_id,
      user.email,
      user.password_hash,
      JSON.stringify(user.roles),
      user.status,
      user.requested_role,
      user.approved_at,
      user.approved_by,
      user.created_at,
      user.mfa_required ? 1 : 0,
      user.email_verify_required ? 1 : 0
    )
    .run();
  return user;
}

export async function countUsers(db: D1Database): Promise<number> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT COUNT(*) AS count FROM users").first<{ count: number }>();
  return row?.count ?? 0;
}

export async function listUsers(db: D1Database): Promise<User[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM users ORDER BY created_at DESC").all<UserRow>();
  return (results ?? []).map(parseUser);
}

export async function getUserByEmail(db: D1Database, email: string): Promise<User | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();
  return row ? parseUser(row) : null;
}

export async function getUserById(db: D1Database, id: string): Promise<User | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first<UserRow>();
  return row ? parseUser(row) : null;
}

/** The user a session row belongs to. Lets the middleware read both rows in one round trip. */
export async function getUserBySessionId(db: D1Database, sessionId: string): Promise<User | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM users WHERE id = (SELECT user_id FROM sessions WHERE id = ?)").bind(sessionId).first<UserRow>();
  return row ? parseUser(row) : null;
}

export async function updateUserAccess(
  db: D1Database,
  id: string,
  input: { status?: UserStatus; roles?: string[]; requested_role?: string | null; approved_by?: string | null }
): Promise<User | null> {
  await ensureSchema(db);
  const existing = await getUserById(db, id);
  if (!existing) return null;
  const status = input.status ?? existing.status;
  const roles = input.roles ?? existing.roles;
  const requestedRole = input.requested_role !== undefined ? input.requested_role : existing.requested_role;
  const approvedAt = status === "active" && existing.status !== "active" ? new Date().toISOString() : existing.approved_at;
  const approvedBy = status === "active" ? input.approved_by ?? existing.approved_by : existing.approved_by;
  await db
    .prepare("UPDATE users SET roles = ?, status = ?, requested_role = ?, approved_at = ?, approved_by = ? WHERE id = ?")
    .bind(JSON.stringify(roles), status, requestedRole, approvedAt, approvedBy, id)
    .run();
  return { ...existing, roles, status, requested_role: requestedRole, approved_at: approvedAt, approved_by: approvedBy };
}

/** Stores a newly-generated TOTP secret as *pending* -- mfa_enabled_at is untouched, so login
 * behavior doesn't change until confirmMfaEnabled() below runs (i.e. the user has proven they can
 * produce a valid code). Safe to call again before confirming: overwrites any earlier pending
 * secret, e.g. if the user re-scans a fresh QR code after an abandoned attempt. */
export async function setMfaSecret(db: D1Database, userId: string, secret: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE users SET mfa_secret = ?, mfa_last_counter = NULL WHERE id = ?").bind(secret, userId).run();
}

/** Only one request may redeem a TOTP time step for the current enrolled seed.
 * The seed predicate also rejects a stale verification racing secret replacement. */
export async function consumeTotpCounter(db: D1Database, userId: string, secret: string, counter: number): Promise<boolean> {
  if (!Number.isSafeInteger(counter) || counter < 0) return false;
  await ensureSchema(db);
  const result = await db.prepare(`UPDATE users SET mfa_last_counter = ? WHERE id = ? AND mfa_secret = ?
    AND (mfa_last_counter IS NULL OR mfa_last_counter < ?)`)
    .bind(counter, userId, secret, counter).run();
  return (result.meta?.changes ?? 0) === 1;
}

export async function confirmMfaEnabled(db: D1Database, userId: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE users SET mfa_enabled_at = ? WHERE id = ?").bind(new Date().toISOString(), userId).run();
}

/** Clears both the secret and the enabled flag, and burns every recovery code -- a half-disabled
 * state (e.g. mfa_secret cleared but mfa_enabled_at left set) must never be reachable, since
 * POST /login only checks mfa_enabled_at but a stray mfa_secret from a previous enrollment could
 * otherwise be reused by whatever re-enrolls next. */
export async function disableMfa(db: D1Database, userId: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE users SET mfa_secret = NULL, mfa_enabled_at = NULL WHERE id = ?").bind(userId).run();
  await db.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(userId).run();
}

/** Replaces every existing recovery code for the user with a fresh set -- called once, from
 * POST /mfa/confirm, right after the codes are generated and shown to the user exactly that one
 * time. Clearing first makes re-enrollment (disable, then enable again) start clean rather than
 * accumulating orphaned rows from a previous enrollment. */
export async function replaceMfaRecoveryCodes(db: D1Database, userId: string, codeHashes: string[]): Promise<void> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  await db.batch([
    db.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(userId),
    ...codeHashes.map(code_hash => db
      .prepare("INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)")
      .bind(crypto.randomUUID(), userId, code_hash, now)),
  ]);
}

/** A conditional update is the redemption boundary: two requests can both read
 * the same unused snapshot, but only one may change used_at from NULL. */
export async function consumeMfaRecoveryCode(db: D1Database, userId: string, codeHash: string): Promise<boolean> {
  await ensureSchema(db);
  const row = await db
    .prepare("SELECT * FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
    .bind(userId, codeHash)
    .first<MfaRecoveryCodeRow>();
  if (!row) return false;
  const result = await db.prepare("UPDATE mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL").bind(new Date().toISOString(), row.id).run();
  return result.meta.changes === 1;
}

export async function getLoginAttempt(db: D1Database, email: string): Promise<LoginAttempt | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM login_attempts WHERE email = ?").bind(email).first<LoginAttemptRow>();
  return row ?? null;
}

export async function recordFailedLoginAttempt(
  db: D1Database,
  input: { email: string; maxAttempts: number; lockoutSeconds: number }
): Promise<LoginAttempt> {
  await ensureSchema(db);
  const now = new Date();
  const updated_at = now.toISOString();
  const deadline = new Date(now.getTime() + input.lockoutSeconds * 1000).toISOString();
  const nextCount = `(CASE WHEN login_attempts.locked_until IS NOT NULL
    AND login_attempts.locked_until <= excluded.updated_at THEN 1 ELSE login_attempts.failed_count + 1 END)`;
  // One SQLite/D1 statement owns the increment. A read/modify/write sequence loses
  // failures when concurrent requests all read the same previous count.
  const row = await db.prepare(`INSERT INTO login_attempts (email, failed_count, locked_until, updated_at)
    VALUES (?, 1, CASE WHEN ? <= 1 THEN ? ELSE NULL END, ?)
    ON CONFLICT(email) DO UPDATE SET
      failed_count = ${nextCount},
      locked_until = CASE WHEN ${nextCount} >= ? THEN ? ELSE NULL END,
      updated_at = excluded.updated_at
    RETURNING email, failed_count, locked_until, updated_at`)
    .bind(input.email, input.maxAttempts, deadline, updated_at, input.maxAttempts, deadline)
    .first<LoginAttemptRow>();
  if (!row) throw new AuthStoreError("login attempt could not be recorded");
  return row;
}

export async function clearLoginAttempts(db: D1Database, email: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM login_attempts WHERE email = ?").bind(email).run();
}

export async function createPasswordResetToken(
  db: D1Database,
  input: { user_id: string; token_hash: string; ttlSeconds: number }
): Promise<PasswordResetToken> {
  await ensureSchema(db);
  const now = new Date();
  const used_at = now.toISOString();
  const token: PasswordResetToken = {
    id: crypto.randomUUID(),
    user_id: input.user_id,
    token_hash: input.token_hash,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + input.ttlSeconds * 1000).toISOString(),
    used_at: null,
  };
  // Void-then-insert as one D1 batch (a single transaction), so two concurrent issues -- a double-
  // clicked "Resend invite", say -- serialize and leave exactly one live token, never two.
  await db.batch([
    db.prepare("UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL").bind(used_at, input.user_id),
    db
      .prepare("INSERT INTO password_reset_tokens (id, user_id, token_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)")
      .bind(token.id, token.user_id, token.token_hash, token.created_at, token.expires_at),
  ]);
  return token;
}

export async function resetPasswordWithToken(
  db: D1Database,
  input: { token_hash: string; passwordHash: () => Promise<string> }
): Promise<User | null> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const token = await db.prepare("SELECT * FROM password_reset_tokens WHERE token_hash = ?").bind(input.token_hash).first<PasswordResetTokenRow>();
  if (!token || token.used_at || token.expires_at <= now) return null;

  const user = await getUserById(db, token.user_id);
  // Pending (signed up, not yet approved) accounts can sign in, so they can reset a password too.
  if (!user || user.status === "disabled") return null;
  const password_hash = await input.passwordHash();

  // Claim the token with a conditional UPDATE and go on only if this request is the one that
  // changed the row. The SELECT above is a fast path, not the guard: two concurrent confirms can
  // both pass it, but only one can flip used_at from NULL, so a link can never set a password twice.
  // Also re-checks expiry and that it wasn't voided by a newer token in the meantime.
  const claim = await db
    .prepare("UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?")
    .bind(now, token.id, now)
    .run();
  if ((claim.meta?.changes ?? 0) !== 1) return null;

  const requiresMfaSetup = user.mfa_required || !user.password_hash.startsWith("pbkdf2:");
  await db.batch([
    db.prepare("UPDATE users SET password_hash = ?, mfa_required = ? WHERE id = ?").bind(password_hash, requiresMfaSetup ? 1 : 0, user.id),
    db.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, user.id),
    // The link arrived in this inbox, which is exactly what email verification proves.
    db.prepare("UPDATE users SET email_verify_required = 0, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?").bind(now, user.id),
  ]);
  return { ...user, password_hash, mfa_required: requiresMfaSetup, email_verify_required: false, email_verified_at: user.email_verified_at ?? now };
}

/**
 * Opportunistic rehash-on-login (see crypto.ts's needsRehash()) -- deliberately does not touch
 * sessions or login_attempts, unlike resetPasswordWithToken()'s explicit user-initiated reset:
 * this is a transparent background upgrade of the stored hash's cost factor, not a security event
 * the user asked for, so nothing else about their account should change.
 */
export async function updatePasswordHash(db: D1Database, userId: string, password_hash: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(password_hash, userId).run();
}

export async function createSession(db: D1Database, input: { user_id: string; tenant_id: string; roles: string[]; ttlSeconds: number }): Promise<Session> {
  await ensureSchema(db);
  const now = new Date();
  const session: Session = {
    id: crypto.randomUUID(),
    user_id: input.user_id,
    tenant_id: input.tenant_id,
    roles: input.roles,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + input.ttlSeconds * 1000).toISOString(),
    revoked_at: null,
  };
  await db
    .prepare("INSERT INTO sessions (id, user_id, tenant_id, roles, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, NULL)")
    .bind(session.id, session.user_id, session.tenant_id, JSON.stringify(session.roles), session.created_at, session.expires_at)
    .run();
  return session;
}

/** Revokes every other live session for a user, keeping the one they're currently using. Called
 * when MFA is switched on: a session that was already stolen must not survive the user adding a
 * second factor, which is the whole reason they're turning it on. */
export async function revokeOtherSessions(db: D1Database, userId: string, keepSessionId: string): Promise<number> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND id != ?")
    .bind(userId, keepSessionId)
    .all<{ id: string }>();
  const count = (results ?? []).length;
  if (count === 0) return 0;
  await db
    .prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id != ?")
    .bind(new Date().toISOString(), userId, keepSessionId)
    .run();
  return count;
}

/** Keeps at most `max` live sessions for a user, revoking the oldest beyond that. Called each time
 * a session is minted, so a credential shared around (or a script logging in in a loop) cannot
 * pile up live sessions: the 24 an automated test held on one account on 2026-11-14 is the case
 * this exists for. Returns how many were revoked. */
export async function revokeExcessSessions(db: D1Database, userId: string, max: number): Promise<number> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC")
    .bind(userId, new Date().toISOString())
    .all<{ id: string }>();
  const excess = (results ?? []).slice(max).map((row) => row.id);
  if (excess.length === 0) return 0;
  const now = new Date().toISOString();
  await db.batch(excess.map((id) => db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now, id)));
  return excess.length;
}

/** Issues a single-use email verification token (the hash only is stored). Voids any earlier
 * token for the same user in the same batch, so only the latest link works. */
export async function createEmailVerificationToken(
  db: D1Database,
  input: { user_id: string; token_hash: string; ttlSeconds: number }
): Promise<void> {
  await ensureSchema(db);
  const now = new Date();
  await db.batch([
    db.prepare("UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL").bind(now.toISOString(), input.user_id),
    db
      .prepare("INSERT INTO email_verification_tokens (id, user_id, token_hash, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)")
      .bind(crypto.randomUUID(), input.user_id, input.token_hash, now.toISOString(), new Date(now.getTime() + input.ttlSeconds * 1000).toISOString()),
  ]);
}

/** Redeems a verification token. Claimed with a conditional UPDATE (like reset tokens) so a link
 * works once. Returns the verified user, or null for an unknown, used or expired token. */
export async function verifyEmailWithToken(db: D1Database, tokenHash: string): Promise<User | null> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  const token = await db.prepare("SELECT * FROM email_verification_tokens WHERE token_hash = ?").bind(tokenHash).first<PasswordResetTokenRow>();
  if (!token || token.used_at || token.expires_at <= now) return null;
  const claim = await db
    .prepare("UPDATE email_verification_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?")
    .bind(now, token.id, now)
    .run();
  if ((claim.meta?.changes ?? 0) !== 1) return null;
  await db.prepare("UPDATE users SET email_verify_required = 0, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?").bind(now, token.user_id).run();
  const user = await getUserById(db, token.user_id);
  return user && user.status !== "disabled" ? user : null;
}

export async function getSession(db: D1Database, id: string): Promise<Session | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM sessions WHERE id = ?").bind(id).first<SessionRow>();
  return row ? { ...row, roles: JSON.parse(row.roles) } : null;
}

export async function revokeSession(db: D1Database, id: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
}

export async function createApiKey(
  db: D1Database,
  input: {
    tenant_id: string;
    key_hash: string;
    label: string;
    roles: string[];
    created_by_user_id?: string | null;
    scopes?: string[] | null;
    expires_at?: string | null;
  }
): Promise<ApiKey> {
  await ensureSchema(db);
  const key: ApiKey = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    key_hash: input.key_hash,
    label: input.label,
    roles: input.roles,
    created_at: new Date().toISOString(),
    revoked_at: null,
    created_by_user_id: input.created_by_user_id ?? null,
    scopes: input.scopes ?? null,
    expires_at: input.expires_at ?? null,
    last_used_at: null,
  };
  await db
    .prepare(
      "INSERT INTO api_keys (id, tenant_id, key_hash, label, roles, created_at, revoked_at, created_by_user_id, scopes, expires_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, NULL)"
    )
    .bind(
      key.id,
      key.tenant_id,
      key.key_hash,
      key.label,
      JSON.stringify(key.roles),
      key.created_at,
      key.created_by_user_id,
      key.scopes ? JSON.stringify(key.scopes) : null,
      key.expires_at
    )
    .run();
  return key;
}

export async function getApiKeyByHash(db: D1Database, hash: string): Promise<ApiKey | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM api_keys WHERE key_hash = ?").bind(hash).first<ApiKeyRow>();
  return row ? parseApiKey(row) : null;
}

export async function listApiKeys(db: D1Database, tenant_id: string): Promise<ApiKey[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenant_id).all<ApiKeyRow>();
  return (results ?? []).map(parseApiKey);
}

/**
 * Revokes one key inside `tenant_id`. When `created_by_user_id` is given the key must also belong to
 * that user -- the ownership check lives in the lookup itself, so a key someone else minted reads
 * exactly like one that doesn't exist (the caller answers 404 either way).
 */
export async function revokeApiKey(db: D1Database, id: string, tenant_id: string, created_by_user_id: string | null = null): Promise<boolean> {
  await ensureSchema(db);
  const existing = created_by_user_id
    ? await db
        .prepare("SELECT id FROM api_keys WHERE id = ? AND tenant_id = ? AND created_by_user_id = ?")
        .bind(id, tenant_id, created_by_user_id)
        .first<{ id: string }>()
    : await db.prepare("SELECT id FROM api_keys WHERE id = ? AND tenant_id = ?").bind(id, tenant_id).first<{ id: string }>();
  if (!existing) return false;
  await db.prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
  return true;
}

/** Revokes every live key a user minted -- called when their account is disabled, so "disable this
 * account" actually cuts off the credentials it issued rather than leaving them working. */
export async function revokeApiKeysForUser(db: D1Database, userId: string): Promise<number> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id FROM api_keys WHERE created_by_user_id = ? AND revoked_at IS NULL")
    .bind(userId)
    .all<{ id: string }>();
  const ids = (results ?? []).map((row) => row.id);
  if (ids.length === 0) return 0;
  await db
    .prepare(`UPDATE api_keys SET revoked_at = ? WHERE created_by_user_id = ? AND revoked_at IS NULL`)
    .bind(new Date().toISOString(), userId)
    .run();
  return ids.length;
}

/** Best-effort last-seen stamp. Never awaited on the auth path's critical result -- a failure here
 * must not turn a valid credential into a 401. */
export async function touchApiKey(db: D1Database, id: string): Promise<void> {
  await db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
}

export interface SettingsAuditEntry {
  id: string;
  tenant_id: string;
  actor_user_id: string;
  actor_tenant_id: string;
  cross_tenant: boolean;
  changed_keys: string[];
  ts: string;
}

/**
 * One row per settings write. The case that matters is a platform operator editing *another*
 * tenant's settings -- `PATCH /settings` accepts a body `tenant_id`, so an admin can overwrite any
 * tenant's Council configuration, Torq settings and environments, and until now that left no trace at
 * all. Values are never stored; only the key names that changed.
 */
export async function recordSettingsChange(
  db: D1Database,
  input: { tenant_id: string; actor_user_id: string; actor_tenant_id: string; changed_keys: string[] }
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO settings_audit (id, tenant_id, actor_user_id, actor_tenant_id, cross_tenant, changed_keys, ts) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(
      crypto.randomUUID(),
      input.tenant_id,
      input.actor_user_id,
      input.actor_tenant_id,
      input.tenant_id === input.actor_tenant_id ? 0 : 1,
      JSON.stringify(input.changed_keys),
      new Date().toISOString()
    )
    .run();
}

export async function listSettingsAudit(db: D1Database, tenant_id: string | null, limit = 100): Promise<SettingsAuditEntry[]> {
  await ensureSchema(db);
  const sql = tenant_id
    ? "SELECT * FROM settings_audit WHERE tenant_id = ? ORDER BY rowid DESC LIMIT ?"
    : "SELECT * FROM settings_audit ORDER BY rowid DESC LIMIT ?";
  const stmt = tenant_id ? db.prepare(sql).bind(tenant_id, limit) : db.prepare(sql).bind(limit);
  const { results } = await stmt.all<{
    id: string;
    tenant_id: string;
    actor_user_id: string;
    actor_tenant_id: string;
    cross_tenant: number;
    changed_keys: string;
    ts: string;
  }>();
  return (results ?? []).map((row) => ({ ...row, cross_tenant: row.cross_tenant === 1, changed_keys: JSON.parse(row.changed_keys) }));
}

export async function getTenantSettings(db: D1Database, tenant_id: string): Promise<TenantSettings> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM tenant_settings WHERE tenant_id = ?").bind(tenant_id).first<TenantSettingsRow>();
  if (!row) return { tenant_id, settings: {}, updated_at: "", updated_by: "" };
  const result = parseTenantSettings(row);
  const { clean, removed } = scrubSetupSettings(result.settings);
  if (removed) {
    // Only replace the exact legacy value we read. A concurrent settings save wins.
    await db.prepare("UPDATE tenant_settings SET settings = ? WHERE tenant_id = ? AND settings = ?")
      .bind(JSON.stringify(clean), tenant_id, row.settings).run();
  }
  return { ...result, settings: clean as Record<string, unknown> };
}

export async function updateTenantSettings(
  db: D1Database,
  input: { tenant_id: string; settings: Record<string, unknown>; updated_by: string }
): Promise<TenantSettings> {
  await ensureSchema(db);
  const updated_at = new Date().toISOString();
  const settings = JSON.stringify(input.settings);
  const existing = await db.prepare("SELECT tenant_id FROM tenant_settings WHERE tenant_id = ?").bind(input.tenant_id).first<{ tenant_id: string }>();
  if (existing) {
    await db
      .prepare("UPDATE tenant_settings SET settings = ?, updated_at = ?, updated_by = ? WHERE tenant_id = ?")
      .bind(settings, updated_at, input.updated_by, input.tenant_id)
      .run();
  } else {
    await db
      .prepare("INSERT INTO tenant_settings (tenant_id, settings, updated_at, updated_by) VALUES (?, ?, ?, ?)")
      .bind(input.tenant_id, settings, updated_at, input.updated_by)
      .run();
  }
  return { tenant_id: input.tenant_id, settings: input.settings, updated_at, updated_by: input.updated_by };
}

/** Persist only the signed envelope, never the bearer handle. */
export async function setSessionToken(db: D1Database, id: string, token: string): Promise<void> {
  await ensureSchema(db);
  const result = await db.prepare("UPDATE sessions SET signed_token = ? WHERE id = ? AND signed_token IS NULL")
    .bind(token, id).run();
  if ((result.meta?.changes ?? 0) !== 1) throw new Error("session token could not be installed");
}
