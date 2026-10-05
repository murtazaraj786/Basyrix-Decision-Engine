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
}

export interface MfaRecoveryCode {
  id: string;
  user_id: string;
  code_hash: string;
  used_at: string | null;
  created_at: string;
}

export interface Session {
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
  `CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id TEXT PRIMARY KEY, settings TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE,
    used_at TEXT, created_at TEXT NOT NULL)`,
  // Deliberately records only *which* settings keys changed, never their values -- tenant_settings
  // holds Council BYOK provider keys and Torq credentials, and an audit trail that copied them
  // would duplicate the secret it exists to protect.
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

async function ensureColumn(db: D1Database, table: string, column: string, ddl: string): Promise<void> {
  const { results } = await db.prepare(`PRAGMA table_info(${table})`).all<{ name: string }>();
  if ((results ?? []).some((row) => row.name === column)) return;
  await db.prepare(ddl).run();
}

async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  for (const stmt of SCHEMA) await db.prepare(stmt).run();
  await ensureColumn(db, "users", "status", "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'");
  await ensureColumn(db, "users", "requested_role", "ALTER TABLE users ADD COLUMN requested_role TEXT");
  await ensureColumn(db, "users", "approved_at", "ALTER TABLE users ADD COLUMN approved_at TEXT");
  await ensureColumn(db, "users", "approved_by", "ALTER TABLE users ADD COLUMN approved_by TEXT");
  await ensureColumn(db, "users", "mfa_secret", "ALTER TABLE users ADD COLUMN mfa_secret TEXT");
  await ensureColumn(db, "users", "mfa_enabled_at", "ALTER TABLE users ADD COLUMN mfa_enabled_at TEXT");
  await ensureColumn(db, "users", "mfa_required", "ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0");
  await ensureColumn(db, "api_keys", "created_by_user_id", "ALTER TABLE api_keys ADD COLUMN created_by_user_id TEXT");
  await ensureColumn(db, "api_keys", "scopes", "ALTER TABLE api_keys ADD COLUMN scopes TEXT");
  await ensureColumn(db, "api_keys", "expires_at", "ALTER TABLE api_keys ADD COLUMN expires_at TEXT");
  await ensureColumn(db, "api_keys", "last_used_at", "ALTER TABLE api_keys ADD COLUMN last_used_at TEXT");
  schemaReady = true;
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
};
type MfaRecoveryCodeRow = { id: string; user_id: string; code_hash: string; used_at: string | null; created_at: string };
type SessionRow = { id: string; user_id: string; tenant_id: string; roles: string; created_at: string; expires_at: string; revoked_at: string | null };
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

/** Everything that authenticates as one user, then the user row itself. Shared by self-service
 * deletion above and a manager removing someone (deleteManagedUser), so the two can't drift on
 * which credential tables count. */
async function purgeUser(db: D1Database, userId: string): Promise<void> {
  for (const stmt of [
    "DELETE FROM sessions WHERE user_id = ?",
    "DELETE FROM api_keys WHERE created_by_user_id = ?",
    "DELETE FROM password_reset_tokens WHERE user_id = ?",
    "DELETE FROM mfa_recovery_codes WHERE user_id = ?",
    "DELETE FROM users WHERE id = ?",
  ]) {
    await db.prepare(stmt).bind(userId).run();
  }
}

/**
 * A user manager permanently removing someone from a workspace. Unlike self-service deletion there
 * is no "you still manage people" refusal: the caller is itself an active manager of that tenant
 * (or a platform admin), so the workspace is never left without anyone to run it. Authorisation --
 * tenant scope, the platform-admin ceiling, not deleting yourself -- is the route's job. The
 * tenant is removed too if this was its last member (an unapproved self-signup's own workspace).
 */
export async function deleteManagedUser(db: D1Database, userId: string): Promise<boolean> {
  await ensureSchema(db);
  const user = await db.prepare("SELECT id, tenant_id FROM users WHERE id = ?").bind(userId).first<{ id: string; tenant_id: string }>();
  if (!user) return false;
  await purgeUser(db, userId);
  await deleteEmptyTenant(db, user.tenant_id);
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

/**
 * Deletes a whole workspace: every member, every credential that authenticates into it (sessions,
 * API keys, reset/invite tokens, MFA recovery codes), its settings (which hold BYOK and Torq
 * secrets), and the tenant row -- all in one D1 batch, so a failure part-way leaves nothing
 * half-deleted and nobody can be invited in between the member delete and the tenant delete.
 * settings_audit is kept: it is the change history, and holds only opaque ids.
 *
 * Writes a tenant_deletions tombstone in the same batch. Product data in other services' databases
 * is keyed by this tenant_id and becomes unreachable the moment the batch commits (no session or
 * key can resolve to it again, and tenant ids are random and never reused); the tombstone is what
 * drives purging it.
 */
export async function deleteTenantCascade(
  db: D1Database,
  tenantId: string,
  actor: { user_id: string; tenant_id: string }
): Promise<TenantDeletion | null> {
  await ensureSchema(db);
  const tenant = await getTenantById(db, tenantId);
  if (!tenant) return null;
  const { results } = await db.prepare("SELECT email FROM users WHERE tenant_id = ?").bind(tenantId).all<{ email: string }>();
  const emails = (results ?? []).map((row) => row.email);
  const deletion: TenantDeletion = {
    id: crypto.randomUUID(),
    tenant_id: tenant.id,
    tenant_name: tenant.name,
    user_count: emails.length,
    actor_user_id: actor.user_id,
    actor_tenant_id: actor.tenant_id,
    deleted_at: new Date().toISOString(),
    downstream_purged_at: null,
  };
  const members = "(SELECT id FROM users WHERE tenant_id = ?)";
  await db.batch([
    db.prepare(`DELETE FROM password_reset_tokens WHERE user_id IN ${members}`).bind(tenantId),
    db.prepare(`DELETE FROM mfa_recovery_codes WHERE user_id IN ${members}`).bind(tenantId),
    db.prepare("DELETE FROM sessions WHERE tenant_id = ?").bind(tenantId),
    db.prepare("DELETE FROM api_keys WHERE tenant_id = ?").bind(tenantId),
    db.prepare("DELETE FROM tenant_settings WHERE tenant_id = ?").bind(tenantId),
    // Lockout buckets are keyed by email, which is personal data that has no reason to outlive
    // the account.
    ...emails.map((email) => db.prepare("DELETE FROM login_attempts WHERE email = ?").bind(email.trim().toLowerCase())),
    db.prepare("DELETE FROM users WHERE tenant_id = ?").bind(tenantId),
    db.prepare("DELETE FROM tenants WHERE id = ?").bind(tenantId),
    db
      .prepare(
        "INSERT INTO tenant_deletions (id, tenant_id, tenant_name, user_count, actor_user_id, actor_tenant_id, deleted_at, downstream_purged_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)"
      )
      .bind(deletion.id, deletion.tenant_id, deletion.tenant_name, deletion.user_count, deletion.actor_user_id, deletion.actor_tenant_id, deletion.deleted_at),
  ]);
  return deletion;
}

export async function listTenantDeletions(db: D1Database, limit = 100): Promise<TenantDeletion[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM tenant_deletions ORDER BY deleted_at DESC LIMIT ?").bind(limit).all<TenantDeletion>();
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
  };
  // mfa_required is deliberately the last column, so positional test fakes that predate it keep
  // reading the earlier binds unchanged.
  await db
    .prepare(
      "INSERT INTO users (id, tenant_id, email, password_hash, roles, status, requested_role, approved_at, approved_by, created_at, mfa_required) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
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
      user.mfa_required ? 1 : 0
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
  await db.prepare("UPDATE users SET mfa_secret = ? WHERE id = ?").bind(secret, userId).run();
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
  await db.prepare("DELETE FROM mfa_recovery_codes WHERE user_id = ?").bind(userId).run();
  const now = new Date().toISOString();
  for (const code_hash of codeHashes) {
    await db
      .prepare("INSERT INTO mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)")
      .bind(crypto.randomUUID(), userId, code_hash, now)
      .run();
  }
}

/** Looks up an unused recovery code by its hash and burns it atomically-enough for this scale
 * (single UPDATE keyed by the row's own id, immediately after the matching SELECT) -- returns
 * whether a matching, not-yet-used code was found. Same hash-then-lookup shape as
 * resetPasswordWithToken()'s token check. */
export async function consumeMfaRecoveryCode(db: D1Database, userId: string, codeHash: string): Promise<boolean> {
  await ensureSchema(db);
  const row = await db
    .prepare("SELECT * FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL")
    .bind(userId, codeHash)
    .first<MfaRecoveryCodeRow>();
  if (!row) return false;
  await db.prepare("UPDATE mfa_recovery_codes SET used_at = ? WHERE id = ?").bind(new Date().toISOString(), row.id).run();
  return true;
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
  const existing = await db.prepare("SELECT * FROM login_attempts WHERE email = ?").bind(input.email).first<LoginAttemptRow>();
  const previousCount = existing?.locked_until && Date.parse(existing.locked_until) <= now.getTime() ? 0 : existing?.failed_count ?? 0;
  const failed_count = previousCount + 1;
  const locked_until = failed_count >= input.maxAttempts ? new Date(now.getTime() + input.lockoutSeconds * 1000).toISOString() : null;

  if (existing) {
    await db
      .prepare("UPDATE login_attempts SET failed_count = ?, locked_until = ?, updated_at = ? WHERE email = ?")
      .bind(failed_count, locked_until, updated_at, input.email)
      .run();
  } else {
    await db
      .prepare("INSERT INTO login_attempts (email, failed_count, locked_until, updated_at) VALUES (?, ?, ?, ?)")
      .bind(input.email, failed_count, locked_until, updated_at)
      .run();
  }
  return { email: input.email, failed_count, locked_until, updated_at };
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
  if (!user || user.status !== "active") return null;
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

  await db.batch([
    db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(password_hash, user.id),
    db.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, user.id),
  ]);
  return { ...user, password_hash };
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
 * tenant's Council BYOK keys, Torq config and environments, and until now that left no trace at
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
  return row ? parseTenantSettings(row) : { tenant_id, settings: {}, updated_at: "", updated_by: "" };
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
