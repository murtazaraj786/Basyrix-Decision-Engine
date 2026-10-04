/**
 * OAuth 2.1 storage for third-party clients acting on a user's behalf -- today, exactly one kind:
 * the Basyrix Shield ChatGPT plugin (services/shield-mcp). auth-api runs the endpoints; every
 * service authenticates the resulting access tokens through middleware.ts.
 *
 * Shape of the design, and why:
 *
 *  - Public clients only (PKCE S256, no client secret). ChatGPT registers itself through dynamic
 *    client registration and can't keep a secret anyway.
 *  - Opaque tokens, stored hashed -- same as API keys and password reset tokens. A JWT would let a
 *    resource server skip the database, but every request here re-reads the user row regardless
 *    (status and roles must take effect immediately), and an opaque token can be revoked outright.
 *  - Every token carries the `resource` (audience) it was issued for and a scope, and the scope maps
 *    to a fixed set of surface grants. A Shield plugin token can reach the spyshield surface and
 *    nothing else, whatever the user's own roles allow.
 *  - Refresh tokens rotate on every use. Presenting one that has already been rotated means it was
 *    copied, so the whole family is revoked (OAuth 2.1 section 4.3.1).
 */
import type { Grant } from "./permissions";

export const OAUTH_SCOPES: Record<string, { grants: Grant[]; description: string }> = {
  spyshield: {
    grants: ["spyshield:read", "spyshield:write"],
    description: "Run Basyrix Shield checks and scans, and read your Shield scan history",
  },
};

export const OAUTH_ACCESS_TTL_SECONDS = 60 * 60; // 1 hour
export const OAUTH_REFRESH_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 days
export const OAUTH_CODE_TTL_SECONDS = 5 * 60;

export interface OAuthClient {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  created_at: string;
}

export interface OAuthCode {
  code_hash: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  code_challenge: string;
  scope: string;
  resource: string;
  expires_at: string;
  used_at: string | null;
}

export interface OAuthToken {
  id: string;
  access_hash: string;
  refresh_hash: string;
  client_id: string;
  user_id: string;
  scope: string;
  resource: string;
  access_expires_at: string;
  refresh_expires_at: string;
  family_id: string;
  created_at: string;
  revoked_at: string | null;
}

const OAUTH_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, redirect_uris TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS oauth_tokens (
    id TEXT PRIMARY KEY, access_hash TEXT NOT NULL UNIQUE, refresh_hash TEXT NOT NULL UNIQUE, client_id TEXT NOT NULL,
    user_id TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL, access_expires_at TEXT NOT NULL,
    refresh_expires_at TEXT NOT NULL, family_id TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE INDEX IF NOT EXISTS oauth_tokens_user ON oauth_tokens (user_id)`,
  `CREATE INDEX IF NOT EXISTS oauth_tokens_family ON oauth_tokens (family_id)`,
];

let oauthSchemaReady = false;

async function ensureOAuthSchema(db: D1Database): Promise<void> {
  if (oauthSchemaReady) return;
  for (const stmt of OAUTH_SCHEMA) await db.prepare(stmt).run();
  oauthSchemaReady = true;
}

/** Test hook: each test's fake database starts empty, so the "already created" flag must too. */
export function resetOAuthSchemaCache(): void {
  oauthSchemaReady = false;
}

/** The grants a space-separated scope string confers. Unknown scope names confer nothing. */
export function grantsForScope(scope: string): Grant[] {
  const out = new Set<Grant>();
  for (const name of scope.split(/\s+/).filter(Boolean)) for (const grant of OAUTH_SCOPES[name]?.grants ?? []) out.add(grant);
  return [...out];
}

export async function createOAuthClient(db: D1Database, input: { client_name: string; redirect_uris: string[] }): Promise<OAuthClient> {
  await ensureOAuthSchema(db);
  const client: OAuthClient = {
    client_id: `bxc_${crypto.randomUUID().replace(/-/g, "")}`,
    client_name: input.client_name,
    redirect_uris: input.redirect_uris,
    created_at: new Date().toISOString(),
  };
  await db
    .prepare("INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)")
    .bind(client.client_id, client.client_name, JSON.stringify(client.redirect_uris), client.created_at)
    .run();
  return client;
}

export async function getOAuthClient(db: D1Database, clientId: string): Promise<OAuthClient | null> {
  await ensureOAuthSchema(db);
  const row = await db
    .prepare("SELECT * FROM oauth_clients WHERE client_id = ?")
    .bind(clientId)
    .first<{ client_id: string; client_name: string; redirect_uris: string; created_at: string }>();
  return row ? { ...row, redirect_uris: JSON.parse(row.redirect_uris) as string[] } : null;
}

export async function createOAuthCode(db: D1Database, input: Omit<OAuthCode, "expires_at" | "used_at">): Promise<void> {
  await ensureOAuthSchema(db);
  const expires_at = new Date(Date.now() + OAUTH_CODE_TTL_SECONDS * 1000).toISOString();
  await db
    .prepare(
      "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, code_challenge, scope, resource, expires_at, used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)"
    )
    .bind(input.code_hash, input.client_id, input.user_id, input.redirect_uri, input.code_challenge, input.scope, input.resource, expires_at)
    .run();
}

/**
 * Claims an authorization code: returns it only if this call is the one that marked it used.
 * Single use is enforced by the conditional UPDATE, not by a prior read, so two token requests
 * racing with the same code can never both succeed.
 */
export async function claimOAuthCode(db: D1Database, codeHash: string): Promise<OAuthCode | null> {
  await ensureOAuthSchema(db);
  const now = new Date().toISOString();
  const claim = await db
    .prepare("UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?")
    .bind(now, codeHash, now)
    .run();
  if ((claim.meta?.changes ?? 0) !== 1) return null;
  return (await db.prepare("SELECT * FROM oauth_codes WHERE code_hash = ?").bind(codeHash).first<OAuthCode>()) ?? null;
}

export async function createOAuthToken(
  db: D1Database,
  input: { access_hash: string; refresh_hash: string; client_id: string; user_id: string; scope: string; resource: string; family_id?: string }
): Promise<OAuthToken> {
  await ensureOAuthSchema(db);
  const now = Date.now();
  const token: OAuthToken = {
    id: crypto.randomUUID(),
    access_hash: input.access_hash,
    refresh_hash: input.refresh_hash,
    client_id: input.client_id,
    user_id: input.user_id,
    scope: input.scope,
    resource: input.resource,
    access_expires_at: new Date(now + OAUTH_ACCESS_TTL_SECONDS * 1000).toISOString(),
    refresh_expires_at: new Date(now + OAUTH_REFRESH_TTL_SECONDS * 1000).toISOString(),
    family_id: input.family_id ?? crypto.randomUUID(),
    created_at: new Date(now).toISOString(),
    revoked_at: null,
  };
  await db
    .prepare(
      "INSERT INTO oauth_tokens (id, access_hash, refresh_hash, client_id, user_id, scope, resource, access_expires_at, refresh_expires_at, family_id, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)"
    )
    .bind(
      token.id,
      token.access_hash,
      token.refresh_hash,
      token.client_id,
      token.user_id,
      token.scope,
      token.resource,
      token.access_expires_at,
      token.refresh_expires_at,
      token.family_id,
      token.created_at
    )
    .run();
  return token;
}

export async function getOAuthTokenByAccessHash(db: D1Database, accessHash: string): Promise<OAuthToken | null> {
  await ensureOAuthSchema(db);
  return (await db.prepare("SELECT * FROM oauth_tokens WHERE access_hash = ?").bind(accessHash).first<OAuthToken>()) ?? null;
}

export async function getOAuthTokenByRefreshHash(db: D1Database, refreshHash: string): Promise<OAuthToken | null> {
  await ensureOAuthSchema(db);
  return (await db.prepare("SELECT * FROM oauth_tokens WHERE refresh_hash = ?").bind(refreshHash).first<OAuthToken>()) ?? null;
}

/** Revokes one token row, reporting whether this call did it -- the refresh-rotation claim. */
export async function claimOAuthTokenForRotation(db: D1Database, id: string): Promise<boolean> {
  await ensureOAuthSchema(db);
  const res = await db
    .prepare("UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .bind(new Date().toISOString(), id)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

export async function revokeOAuthTokenFamily(db: D1Database, familyId: string): Promise<void> {
  await ensureOAuthSchema(db);
  await db
    .prepare("UPDATE oauth_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
    .bind(new Date().toISOString(), familyId)
    .run();
}

/** Called when a password is reset or an account deleted: no third-party grant outlives either. */
export async function revokeOAuthTokensForUser(db: D1Database, userId: string): Promise<void> {
  await ensureOAuthSchema(db);
  await db
    .prepare("UPDATE oauth_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
    .bind(new Date().toISOString(), userId)
    .run();
}
