/** Tenant-scoped CSPM connections and the latest result for each check/resource. */
import type { AwsCredentials } from "./aws";
import type { CheckResult, Severity } from "./checks-aws";

export interface Connection {
  id: string; tenant_id: string; name: string; provider: "aws"; account_id: string;
  regions: string[]; endpoint: string | null; created_at: string; updated_at: string;
}
export interface StoredResult extends CheckResult {
  connection_id: string; check_id: string; title: string; severity: Severity; service: string;
  cis: string; remediation: string; first_seen: string; last_seen: string; resolved: boolean;
  situation_id: string | null;
}
const ready = new WeakSet<D1Database>();
async function schema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await db.prepare(`CREATE TABLE IF NOT EXISTS cspm_connections (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, provider TEXT NOT NULL,
    account_id TEXT NOT NULL, regions TEXT NOT NULL, endpoint TEXT, encrypted_credentials TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_cspm_connections_tenant ON cspm_connections(tenant_id)").run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS cspm_results (
    connection_id TEXT NOT NULL, tenant_id TEXT NOT NULL, check_id TEXT NOT NULL, resource TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, service TEXT NOT NULL, cis TEXT NOT NULL,
    remediation TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved INTEGER NOT NULL DEFAULT 0,
    situation_id TEXT, PRIMARY KEY(connection_id, check_id, resource))`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_cspm_results_tenant ON cspm_results(tenant_id, connection_id)").run();
  ready.add(db);
}

const publicConnection = (r: any): Connection => ({ ...r, regions: JSON.parse(r.regions), endpoint: r.endpoint ?? null, encrypted_credentials: undefined });
export async function listConnections(db: D1Database, tenant: string): Promise<Connection[]> {
  await schema(db);
  const rows = await db.prepare("SELECT id, tenant_id, name, provider, account_id, regions, endpoint, created_at, updated_at FROM cspm_connections WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenant).all<any>();
  return (rows.results ?? []).map(publicConnection);
}
export async function getConnection(db: D1Database, tenant: string, id: string): Promise<(Connection & { encrypted_credentials: string }) | null> {
  await schema(db);
  const row = await db.prepare("SELECT * FROM cspm_connections WHERE tenant_id = ? AND id = ?").bind(tenant, id).first<any>();
  return row ? { ...publicConnection(row), encrypted_credentials: row.encrypted_credentials } : null;
}
export async function createConnection(db: D1Database, input: Connection & { encrypted_credentials: string }): Promise<void> {
  await schema(db);
  await db.prepare("INSERT INTO cspm_connections (id, tenant_id, name, provider, account_id, regions, endpoint, encrypted_credentials, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(input.id, input.tenant_id, input.name, input.provider, input.account_id, JSON.stringify(input.regions), input.endpoint, input.encrypted_credentials, input.created_at, input.updated_at).run();
}
export async function updateConnection(db: D1Database, tenant: string, id: string, name: string, regions: string[]): Promise<boolean> {
  await schema(db);
  const r = await db.prepare("UPDATE cspm_connections SET name = ?, regions = ?, updated_at = ? WHERE tenant_id = ? AND id = ?").bind(name, JSON.stringify(regions), new Date().toISOString(), tenant, id).run();
  return (r.meta?.changes ?? 0) > 0;
}
export async function deleteConnection(db: D1Database, tenant: string, id: string): Promise<boolean> {
  await schema(db);
  const r = await db.prepare("DELETE FROM cspm_connections WHERE tenant_id = ? AND id = ?").bind(tenant, id).run();
  if ((r.meta?.changes ?? 0) === 0) return false;
  await db.prepare("DELETE FROM cspm_results WHERE tenant_id = ? AND connection_id = ?").bind(tenant, id).run();
  return true;
}
export async function listResults(db: D1Database, tenant: string, connectionId?: string): Promise<StoredResult[]> {
  await schema(db);
  const q = connectionId
    ? db.prepare("SELECT * FROM cspm_results WHERE tenant_id = ? AND connection_id = ? ORDER BY severity, service, check_id, resource").bind(tenant, connectionId)
    : db.prepare("SELECT * FROM cspm_results WHERE tenant_id = ? ORDER BY severity, service, check_id, resource").bind(tenant);
  const rows = await q.all<any>();
  return (rows.results ?? []).map((r) => ({ ...r, resolved: !!r.resolved }));
}
export async function saveResult(db: D1Database, tenant: string, connectionId: string, r: StoredResult): Promise<boolean> {
  await schema(db);
  const prior = await db.prepare("SELECT status, resolved, first_seen, situation_id FROM cspm_results WHERE tenant_id = ? AND connection_id = ? AND check_id = ? AND resource = ?")
    .bind(tenant, connectionId, r.check_id, r.resource).first<{ status: string; resolved: number; first_seen: string; situation_id: string | null }>();
  await db.prepare(`INSERT INTO cspm_results (tenant_id, connection_id, check_id, resource, title, severity, service, cis, remediation, status, detail, first_seen, last_seen, resolved, situation_id)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(connection_id, check_id, resource) DO UPDATE SET title=excluded.title, severity=excluded.severity,
    service=excluded.service, cis=excluded.cis, remediation=excluded.remediation, status=excluded.status,
    detail=excluded.detail, last_seen=excluded.last_seen, resolved=excluded.resolved,
    situation_id=COALESCE(excluded.situation_id, cspm_results.situation_id)
    WHERE cspm_results.tenant_id=excluded.tenant_id`)
    .bind(tenant, connectionId, r.check_id, r.resource, r.title, r.severity, r.service, r.cis, r.remediation,
      r.status, r.detail, prior?.first_seen ?? r.first_seen, r.last_seen, r.status === "pass" ? 1 : 0, r.situation_id).run();
  return r.status === "fail" && (!prior || prior.status !== "fail" || !!prior.resolved);
}
export async function setResultSituation(db: D1Database, tenant: string, connectionId: string, checkId: string, resource: string, situationId: string): Promise<void> {
  await schema(db);
  await db.prepare("UPDATE cspm_results SET situation_id = ? WHERE tenant_id = ? AND connection_id = ? AND check_id = ? AND resource = ?")
    .bind(situationId, tenant, connectionId, checkId, resource).run();
}
export async function resolveMissingResults(db: D1Database, tenant: string, connectionId: string, checkId: string, seen: string[], at: string): Promise<void> {
  await schema(db);
  const old = await db.prepare("SELECT resource FROM cspm_results WHERE tenant_id = ? AND connection_id = ? AND check_id = ? AND resolved = 0").bind(tenant, connectionId, checkId).all<{ resource: string }>();
  for (const row of old.results ?? []) if (!seen.includes(row.resource)) await db.prepare("UPDATE cspm_results SET resolved = 1, last_seen = ? WHERE tenant_id = ? AND connection_id = ? AND check_id = ? AND resource = ?")
    .bind(at, tenant, connectionId, checkId, row.resource).run();
}

/** HKDF gives the fallback its own key domain; ciphertext includes a random 96-bit GCM nonce. */
async function key(secret: string, fallback: boolean): Promise<CryptoKey> {
  if (fallback) {
    const source = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("basyrix-cspm-v1"), info: new TextEncoder().encode("cspm-credential-encryption") }, source, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unb64 = (value: string) => Uint8Array.from(atob(value), (x) => x.charCodeAt(0));
export async function encryptCredentials(credentials: AwsCredentials, secret: string, fallback: boolean): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key(secret, fallback), new TextEncoder().encode(JSON.stringify(credentials)));
  return `v1.${b64(iv)}.${b64(new Uint8Array(cipher))}`;
}
export async function decryptCredentials(value: string, secret: string, fallback: boolean): Promise<AwsCredentials> {
  const [version, iv, cipher] = value.split(".");
  if (version !== "v1" || !iv || !cipher) throw new Error("Unsupported credential encoding");
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await key(secret, fallback), unb64(cipher));
  return JSON.parse(new TextDecoder().decode(plain));
}
