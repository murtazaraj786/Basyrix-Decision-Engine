/**
 * Persistence for the auth system: tenants, users, sessions (a real row per session so logout can
 * actually revoke it, not just JWT expiry), and API keys. Bound as AUTH_DB into auth-api (which
 * owns writes: signup/login/logout/key issuance) and every other backend Worker (which only ever
 * reads, to check session revocation and look up API keys) -- same ensureSchema/CREATE TABLE IF
 * NOT EXISTS idiom every other service in this repo already uses, no migrations folder.
 */
export class AuthStoreError extends Error {}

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
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, roles TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, roles TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL, roles TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)`,
];

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  for (const stmt of SCHEMA) await db.prepare(stmt).run();
  schemaReady = true;
}

type UserRow = { id: string; tenant_id: string; email: string; password_hash: string; roles: string; created_at: string };
type SessionRow = { id: string; user_id: string; tenant_id: string; roles: string; created_at: string; expires_at: string; revoked_at: string | null };
type ApiKeyRow = { id: string; tenant_id: string; key_hash: string; label: string; roles: string; created_at: string; revoked_at: string | null };

export async function createTenant(db: D1Database, name: string): Promise<Tenant> {
  await ensureSchema(db);
  const tenant: Tenant = { id: crypto.randomUUID(), name, created_at: new Date().toISOString() };
  await db.prepare("INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)").bind(tenant.id, tenant.name, tenant.created_at).run();
  return tenant;
}

export async function createUser(db: D1Database, input: { tenant_id: string; email: string; password_hash: string; roles: string[] }): Promise<User> {
  await ensureSchema(db);
  const existing = await db.prepare("SELECT id FROM users WHERE email = ?").bind(input.email).first<{ id: string }>();
  if (existing) throw new AuthStoreError("email already registered");
  const user: User = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    email: input.email,
    password_hash: input.password_hash,
    roles: input.roles,
    created_at: new Date().toISOString(),
  };
  await db
    .prepare("INSERT INTO users (id, tenant_id, email, password_hash, roles, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(user.id, user.tenant_id, user.email, user.password_hash, JSON.stringify(user.roles), user.created_at)
    .run();
  return user;
}

/** Backs the first-user-becomes-admin bootstrap in auth-api's /signup. */
export async function countUsers(db: D1Database): Promise<number> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT COUNT(*) AS count FROM users").first<{ count: number }>();
  return row?.count ?? 0;
}

export async function getUserByEmail(db: D1Database, email: string): Promise<User | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();
  return row ? { ...row, roles: JSON.parse(row.roles) } : null;
}

export async function getUserById(db: D1Database, id: string): Promise<User | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM users WHERE id = ?").bind(id).first<UserRow>();
  return row ? { ...row, roles: JSON.parse(row.roles) } : null;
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

export async function getSession(db: D1Database, id: string): Promise<Session | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM sessions WHERE id = ?").bind(id).first<SessionRow>();
  return row ? { ...row, roles: JSON.parse(row.roles) } : null;
}

export async function revokeSession(db: D1Database, id: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
}

export async function createApiKey(db: D1Database, input: { tenant_id: string; key_hash: string; label: string; roles: string[] }): Promise<ApiKey> {
  await ensureSchema(db);
  const key: ApiKey = {
    id: crypto.randomUUID(),
    tenant_id: input.tenant_id,
    key_hash: input.key_hash,
    label: input.label,
    roles: input.roles,
    created_at: new Date().toISOString(),
    revoked_at: null,
  };
  await db
    .prepare("INSERT INTO api_keys (id, tenant_id, key_hash, label, roles, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, NULL)")
    .bind(key.id, key.tenant_id, key.key_hash, key.label, JSON.stringify(key.roles), key.created_at)
    .run();
  return key;
}

export async function getApiKeyByHash(db: D1Database, hash: string): Promise<ApiKey | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM api_keys WHERE key_hash = ?").bind(hash).first<ApiKeyRow>();
  return row ? { ...row, roles: JSON.parse(row.roles) } : null;
}

export async function listApiKeys(db: D1Database, tenant_id: string): Promise<ApiKey[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenant_id).all<ApiKeyRow>();
  return (results ?? []).map((r) => ({ ...r, roles: JSON.parse(r.roles) }));
}

export async function revokeApiKey(db: D1Database, id: string, tenant_id: string): Promise<boolean> {
  await ensureSchema(db);
  const existing = await db.prepare("SELECT id FROM api_keys WHERE id = ? AND tenant_id = ?").bind(id, tenant_id).first<{ id: string }>();
  if (!existing) return false;
  await db.prepare("UPDATE api_keys SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
  return true;
}
