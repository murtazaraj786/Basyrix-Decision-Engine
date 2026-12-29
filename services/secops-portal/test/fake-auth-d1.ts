/**
 * Same in-memory AUTH_DB stand-in as services/auth-api/test/fake-d1.ts (covers the query shapes
 * services/shared/auth/store.ts issues) -- duplicated here rather than imported, matching this
 * repo's existing convention of each service owning its own test fakes (see services/secops-api/
 * test/fake-d1.ts for the audit-table equivalent).
 */
export interface TenantRow {
  id: string;
  name: string;
  created_at: string;
}

export interface UserRow {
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
}

export interface SessionRow {
  id: string;
  user_id: string;
  tenant_id: string;
  roles: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface ApiKeyRow {
  id: string;
  tenant_id: string;
  key_hash: string;
  label: string;
  roles: string;
  created_at: string;
  revoked_at: string | null;
  created_by_user_id: string | null;
  scopes: string | null;
  expires_at: string | null;
  last_used_at: string | null;
}

class FakeStatement {
  constructor(
    private readonly db: FakeAuthD1,
    private readonly sql: string,
    private readonly binds: unknown[] = []
  ) {}

  bind(...values: unknown[]): FakeStatement {
    return new FakeStatement(this.db, this.sql, values);
  }

  async run(): Promise<{ success: true }> {
    const sql = this.sql.trim();
    if (/^CREATE TABLE/i.test(sql)) return { success: true };
    if (/^ALTER TABLE users ADD COLUMN/i.test(sql)) return { success: true };
    if (/^ALTER TABLE api_keys ADD COLUMN/i.test(sql)) return { success: true };

    if (/^INSERT INTO tenants/i.test(sql)) {
      const [id, name, created_at] = this.binds as [string, string, string];
      this.db.tenants.push({ id, name, created_at });
      return { success: true };
    }
    if (/^INSERT INTO users/i.test(sql)) {
      const [id, tenant_id, email, password_hash, roles, statusOrCreatedAt, requested_role, approved_at, approved_by, created_at] = this.binds as [
        string,
        string,
        string,
        string,
        string,
        string,
        string | null,
        string | null,
        string | null,
        string | undefined,
      ];
      this.db.users.push({
        id,
        tenant_id,
        email,
        password_hash,
        roles,
        status: created_at ? statusOrCreatedAt : undefined,
        requested_role: created_at ? requested_role : undefined,
        approved_at: created_at ? approved_at : undefined,
        approved_by: created_at ? approved_by : undefined,
        created_at: created_at ?? statusOrCreatedAt,
      });
      return { success: true };
    }
    if (/^INSERT INTO sessions/i.test(sql)) {
      const [id, user_id, tenant_id, roles, created_at, expires_at] = this.binds as [string, string, string, string, string, string];
      this.db.sessions.push({ id, user_id, tenant_id, roles, created_at, expires_at, revoked_at: null });
      return { success: true };
    }
    if (/^UPDATE sessions SET revoked_at/i.test(sql)) {
      const [revoked_at, id] = this.binds as [string, string];
      const row = this.db.sessions.find((s) => s.id === id);
      if (row) row.revoked_at = revoked_at;
      return { success: true };
    }
    if (/^INSERT INTO api_keys/i.test(sql)) {
      const [id, tenant_id, key_hash, label, roles, created_at, created_by_user_id, scopes, expires_at] = this.binds as [
        string,
        string,
        string,
        string,
        string,
        string,
        string | null,
        string | null,
        string | null,
      ];
      this.db.apiKeys.push({
        id,
        tenant_id,
        key_hash,
        label,
        roles,
        created_at,
        revoked_at: null,
        created_by_user_id: created_by_user_id ?? null,
        scopes: scopes ?? null,
        expires_at: expires_at ?? null,
        last_used_at: null,
      });
      return { success: true };
    }
    // Must precede the generic revoked_at branch -- the bulk form binds (revoked_at, user_id).
    if (/^UPDATE api_keys SET revoked_at = \? WHERE created_by_user_id = \?/i.test(sql)) {
      const [revoked_at, user_id] = this.binds as [string, string];
      for (const row of this.db.apiKeys.filter((k) => k.created_by_user_id === user_id && !k.revoked_at)) row.revoked_at = revoked_at;
      return { success: true };
    }
    if (/^UPDATE api_keys SET last_used_at = \? WHERE id = \?/i.test(sql)) {
      const [last_used_at, id] = this.binds as [string, string];
      const row = this.db.apiKeys.find((k) => k.id === id);
      if (row) row.last_used_at = last_used_at;
      return { success: true };
    }
    if (/^UPDATE api_keys SET revoked_at/i.test(sql)) {
      const [revoked_at, id] = this.binds as [string, string];
      const row = this.db.apiKeys.find((k) => k.id === id);
      if (row) row.revoked_at = revoked_at;
      return { success: true };
    }

    if (/^INSERT INTO tenant_settings/i.test(sql)) {
      const [tenant_id, settings, updated_at, updated_by] = this.binds as [string, string, string, string];
      const idx = this.db.tenantSettings.findIndex((r) => r.tenant_id === tenant_id);
      const row = { tenant_id, settings, updated_at, updated_by };
      if (idx >= 0) this.db.tenantSettings[idx] = row;
      else this.db.tenantSettings.push(row);
      return { success: true };
    }

    throw new Error(`FakeAuthD1: unsupported statement for .run(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();
    if (/^SELECT id FROM users WHERE email = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.email === this.binds[0]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT \* FROM users WHERE email = \?/i.test(sql)) {
      return (this.db.users.find((u) => u.email === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM users WHERE id = \(SELECT user_id FROM sessions WHERE id = \?\)/i.test(sql)) {
      const owner = this.db.sessions.find((s) => s.id === this.binds[0])?.user_id;
      return (this.db.users.find((u) => u.id === owner) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM users WHERE id = \?/i.test(sql)) {
      return (this.db.users.find((u) => u.id === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM sessions WHERE id = \?/i.test(sql)) {
      return (this.db.sessions.find((s) => s.id === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM api_keys WHERE key_hash = \?/i.test(sql)) {
      return (this.db.apiKeys.find((k) => k.key_hash === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT id FROM api_keys WHERE id = \? AND tenant_id = \?/i.test(sql)) {
      const row = this.db.apiKeys.find((k) => k.id === this.binds[0] && k.tenant_id === this.binds[1]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT (\*|tenant_id) FROM tenant_settings WHERE tenant_id = \?/i.test(sql)) {
      const row = this.db.tenantSettings.find((r) => r.tenant_id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }

    throw new Error(`FakeAuthD1: unsupported statement for .first(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();
    if (/^PRAGMA table_info\(sessions\)/i.test(sql)) return { results: [{ name: "signed_token" }] as unknown as T[] };
    if (/^PRAGMA table_info\(users\)/i.test(sql)) {
      return {
        results: [
          "id",
          "tenant_id",
          "email",
          "password_hash",
          "roles",
          "status",
          "requested_role",
          "approved_at",
          "approved_by",
          "created_at",
          "mfa_secret",
          "mfa_enabled_at",
        ].map((name) => ({ name })) as unknown as T[],
      };
    }
    if (/^PRAGMA table_info\(api_keys\)/i.test(sql)) {
      return {
        results: [
          "id",
          "tenant_id",
          "key_hash",
          "label",
          "roles",
          "created_at",
          "revoked_at",
          "created_by_user_id",
          "scopes",
          "expires_at",
          "last_used_at",
        ].map((name) => ({ name })) as unknown as T[],
      };
    }
    if (/^SELECT id FROM api_keys WHERE created_by_user_id = \? AND revoked_at IS NULL/i.test(sql)) {
      const results = this.db.apiKeys.filter((k) => k.created_by_user_id === this.binds[0] && !k.revoked_at).map((k) => ({ id: k.id }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM api_keys WHERE tenant_id = \?/i.test(sql)) {
      const results = this.db.apiKeys.filter((k) => k.tenant_id === this.binds[0]).sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { results: results as unknown as T[] };
    }
    throw new Error(`FakeAuthD1: unsupported statement for .all(): ${sql}`);
  }
}

export class FakeAuthD1 {
  tenants: TenantRow[] = [];
  users: UserRow[] = [];
  sessions: SessionRow[] = [];
  apiKeys: ApiKeyRow[] = [];
  /** Only the council panel is read from here (see configuredCouncil in src/council-client.ts). */
  tenantSettings: Array<{ tenant_id: string; settings: string; updated_at: string; updated_by: string }> = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
