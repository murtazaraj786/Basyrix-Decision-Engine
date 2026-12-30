/**
 * Minimal in-memory stand-in for the Workers D1 binding -- covers only the query shapes
 * services/shared/auth/store.ts actually issues, across tenants, users, sessions, api_keys, and
 * tenant_settings.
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
  status: string;
  requested_role: string | null;
  approved_at: string | null;
  approved_by: string | null;
  created_at: string;
  mfa_secret: string | null;
  mfa_enabled_at: string | null;
  mfa_required?: number;
  mfa_last_counter?: number | null;
  email_verify_required?: number;
  email_verified_at?: string | null;
}

export interface SettingsAuditRow {
  id: string;
  tenant_id: string;
  actor_user_id: string;
  actor_tenant_id: string;
  cross_tenant: number;
  changed_keys: string;
  ts: string;
}

export interface TenantDeletionRow {
  id: string;
  tenant_id: string;
  tenant_name: string;
  user_count: number;
  actor_user_id: string;
  actor_tenant_id: string;
  deleted_at: string;
  downstream_purged_at: string | null;
}

export interface MfaRecoveryCodeRow {
  id: string;
  user_id: string;
  code_hash: string;
  used_at: string | null;
  created_at: string;
}

export interface SessionRow {
  signed_token?: string | null;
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

export interface LoginAttemptRow {
  email: string;
  failed_count: number;
  locked_until: string | null;
  updated_at: string;
}

export interface PasswordResetTokenRow {
  id: string;
  user_id: string;
  token_hash: string;
  created_at: string;
  expires_at: string;
  used_at: string | null;
}

export interface TenantSettingsRow {
  tenant_id: string;
  settings: string;
  updated_at: string;
  updated_by: string;
}

export interface InboundEmailRow {
  id: string;
  message_id: string | null;
  from_address: string;
  header_from_address?: string | null;
  header_from_name?: string | null;
  to_address: string;
  subject: string | null;
  raw_size: number;
  received_at: string;
  body_text: string | null;
  body_html: string | null;
  forwarded_at: string | null;
}

export interface InboundEmailAttachmentRow {
  id: string;
  email_id: string;
  filename: string;
  content_type: string;
  size: number;
  r2_key: string;
  created_at: string;
}

class FakeStatement {
  constructor(
    private readonly db: FakeD1,
    private readonly sql: string,
    private readonly binds: unknown[] = []
  ) {}

  bind(...values: unknown[]): FakeStatement {
    return new FakeStatement(this.db, this.sql, values);
  }

  async run(): Promise<{ success: true; meta?: { changes: number } }> {
    const sql = this.sql.trim();

    // Guard clauses the deletion code appends to whole statements (see MANAGED_USER_GUARD and
    // NO_PLATFORM_ADMIN_GUARD in store.ts). Evaluated against current state, which is what makes
    // them meaningful: a guard that fails turns the statement into a no-op, and the rest of the
    // statement is then handled by the ordinary matchers below with the guard's binds removed.
    {
      const managed = sql.match(/^(.*) AND EXISTS \(SELECT 1 FROM users WHERE id = \? AND tenant_id = \? AND \(\? = 1 OR roles NOT LIKE '%"admin"%'\)\)$/is);
      if (managed && !/^INSERT INTO tenant_deletions/i.test(sql)) {
        const [userId, tenantId, allowAdmin] = this.binds.slice(-3) as [string, string, number];
        const target = this.db.users.find((u) => u.id === userId);
        const ok = !!target && target.tenant_id === tenantId && (allowAdmin === 1 || !(JSON.parse(target.roles) as string[]).includes("admin"));
        if (!ok) return { success: true, meta: { changes: 0 } };
        return new FakeStatement(this.db, managed[1], this.binds.slice(0, -3)).run();
      }
      const noAdmin = sql.match(/^(.*) AND NOT EXISTS \(SELECT 1 FROM users WHERE tenant_id = \? AND roles LIKE '%"admin"%'\)$/is);
      if (noAdmin && !/^INSERT INTO tenant_deletions/i.test(sql)) {
        const tenantId = this.binds[this.binds.length - 1] as string;
        if (this.db.tenantHasPlatformAdmin(tenantId)) return { success: true, meta: { changes: 0 } };
        return new FakeStatement(this.db, noAdmin[1], this.binds.slice(0, -1)).run();
      }
    }
    if (/^CREATE (TABLE|(UNIQUE )?INDEX)/i.test(sql)) return { success: true };
    if (/^ALTER TABLE users ADD COLUMN/i.test(sql)) return { success: true };
    if (/^ALTER TABLE inbound_email ADD COLUMN/i.test(sql)) return { success: true };
    if (/^ALTER TABLE api_keys ADD COLUMN/i.test(sql)) return { success: true };

    if (/^INSERT INTO tenants/i.test(sql)) {
      const [id, name, created_at] = this.binds as [string, string, string];
      this.db.tenants.push({ id, name, created_at });
      return { success: true };
    }

    if (/^UPDATE tenants SET name = \? WHERE id = \?/i.test(sql)) {
      const [name, id] = this.binds as [string, string];
      const tenant = this.db.tenants.find((t) => t.id === id);
      if (tenant) tenant.name = name;
      return { success: true, meta: { changes: tenant ? 1 : 0 } };
    }

    if (/^INSERT INTO setup_credentials/i.test(sql)) {
      const [tenant_id, owner, provider, envelope] = this.binds as [string, string, string, string];
      this.db.setupCredentials = this.db.setupCredentials.filter((row) =>
        row.tenant_id !== tenant_id || row.owner !== owner || row.provider !== provider);
      this.db.setupCredentials.push({ tenant_id, owner, provider, envelope });
      return { success: true };
    }
    if (/^DELETE FROM setup_credentials WHERE tenant_id = \? AND owner = \? AND provider = \?$/i.test(sql)) {
      const [tenant, owner, provider] = this.binds;
      this.db.setupCredentials = this.db.setupCredentials.filter((row) =>
        row.tenant_id !== tenant || row.owner !== owner || row.provider !== provider);
      return { success: true };
    }
    if (/^DELETE FROM setup_credentials WHERE owner = \?$/i.test(sql)) {
      this.db.setupCredentials = this.db.setupCredentials.filter((row) => row.owner !== this.binds[0]);
      return { success: true };
    }

    // deleteUserAccount(): one statement per table, all keyed by the user id.
    {
      const del = sql.match(/^DELETE FROM (sessions|api_keys|password_reset_tokens|mfa_recovery_codes|users) WHERE (user_id|created_by_user_id|id) = \?$/i);
      if (del) {
        const [userId] = this.binds as [string];
        const key = del[2] as "user_id" | "created_by_user_id" | "id";
        const table = { sessions: "sessions", api_keys: "apiKeys", password_reset_tokens: "passwordResetTokens", mfa_recovery_codes: "mfaRecoveryCodes", users: "users" }[del[1].toLowerCase()] as "sessions" | "apiKeys" | "passwordResetTokens" | "mfaRecoveryCodes" | "users";
        const rows = this.db[table] as unknown as Record<string, unknown>[];
        const kept = rows.filter((r) => r[key] !== userId);
        (this.db as unknown as Record<string, unknown>)[table] = kept;
        return { success: true, meta: { changes: rows.length - kept.length } };
      }
    }

    // deleteTenantCascade(): one batch of tenant-keyed deletes, the per-user tables reached through
    // a members subquery that has to be evaluated before the users themselves are removed -- the
    // real batch orders it that way, and so does this fake by applying statements in sequence.
    {
      const viaMembers = sql.match(/^DELETE FROM (password_reset_tokens|mfa_recovery_codes) WHERE user_id IN \(SELECT id FROM users WHERE tenant_id = \?\)$/i);
      if (viaMembers) {
        const ids = new Set(this.db.users.filter((u) => u.tenant_id === this.binds[0]).map((u) => u.id));
        const table = viaMembers[1].toLowerCase() === "password_reset_tokens" ? "passwordResetTokens" : "mfaRecoveryCodes";
        const rows = this.db[table] as Array<{ user_id: string }>;
        const kept = rows.filter((r) => !ids.has(r.user_id));
        (this.db as unknown as Record<string, unknown>)[table] = kept;
        return { success: true, meta: { changes: rows.length - kept.length } };
      }
      const byTenant = sql.match(/^DELETE FROM (sessions|api_keys|tenant_settings|setup_credentials|users) WHERE tenant_id = \?$/i);
      if (byTenant) {
        const table = { sessions: "sessions", api_keys: "apiKeys", tenant_settings: "tenantSettings", setup_credentials: "setupCredentials", users: "users" }[byTenant[1].toLowerCase()]!;
        const rows = (this.db as unknown as Record<string, Array<{ tenant_id: string }>>)[table];
        const kept = rows.filter((r) => r.tenant_id !== this.binds[0]);
        (this.db as unknown as Record<string, unknown>)[table] = kept;
        return { success: true, meta: { changes: rows.length - kept.length } };
      }
    }
    if (/^DELETE FROM tenants WHERE id = \?$/i.test(sql)) {
      const before = this.db.tenants.length;
      this.db.tenants = this.db.tenants.filter((t) => t.id !== this.binds[0]);
      return { success: true, meta: { changes: before - this.db.tenants.length } };
    }
    // deleteTenantCascade()'s tombstone: INSERT ... SELECT from tenants, written only while the
    // tenant exists and holds no platform admin.
    if (/^INSERT INTO tenant_deletions .* SELECT \?, id, name, \(SELECT COUNT\(\*\) FROM users WHERE tenant_id = \?\), \?, \?, \?, NULL FROM tenants WHERE id = \? AND NOT EXISTS/is.test(sql)) {
      const [id, countTenant, actor_user_id, actor_tenant_id, deleted_at, tenantId, guardTenant] = this.binds as string[];
      const tenant = this.db.tenants.find((t) => t.id === tenantId);
      if (!tenant || this.db.tenantHasPlatformAdmin(guardTenant)) return { success: true, meta: { changes: 0 } };
      const user_count = this.db.users.filter((u) => u.tenant_id === countTenant).length;
      this.db.tenantDeletions.push({ id, tenant_id: tenant.id, tenant_name: tenant.name, user_count, actor_user_id, actor_tenant_id, deleted_at, downstream_purged_at: null });
      return { success: true, meta: { changes: 1 } };
    }
    if (/^UPDATE tenant_deletions SET downstream_purged_at = \? WHERE id = \? AND downstream_purged_at IS NULL/i.test(sql)) {
      const [at, id] = this.binds as [string, string];
      const row = this.db.tenantDeletions.find((d) => d.id === id && !d.downstream_purged_at);
      if (row) row.downstream_purged_at = at;
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }

    // Mirrors deleteEmptyTenant()'s guard: the NOT EXISTS clause is the whole point of the
    // statement, so the fake has to honour it rather than deleting unconditionally.
    if (/^DELETE FROM tenants WHERE id = \? AND NOT EXISTS/i.test(sql)) {
      const [id] = this.binds as [string];
      const hasMembers = this.db.users.some((u) => u.tenant_id === id);
      const before = this.db.tenants.length;
      if (!hasMembers) this.db.tenants = this.db.tenants.filter((t) => t.id !== id);
      return { success: true, meta: { changes: before - this.db.tenants.length } };
    }

    if (/^INSERT INTO users/i.test(sql)) {
      const [id, tenant_id, email, password_hash, roles, status, requested_role, approved_at, approved_by, created_at, mfa_required, email_verify_required] = this.binds as [
        string,
        string,
        string,
        string,
        string,
        string,
        string | null,
        string | null,
        string | null,
        string,
        number | undefined,
        number | undefined,
      ];
      // mfa_secret/mfa_enabled_at aren't part of this INSERT's column list (SQLite defaults
      // omitted columns to NULL) -- set explicitly here since this fake has no real column
      // defaults of its own.
      this.db.users.push({
        id,
        tenant_id,
        email,
        password_hash,
        roles,
        status,
        requested_role,
        approved_at,
        approved_by,
        created_at,
        mfa_secret: null,
        mfa_enabled_at: null,
        mfa_required: mfa_required ?? 0,
        email_verify_required: email_verify_required ?? 0,
        email_verified_at: null,
      });
      return { success: true };
    }

    if (/^UPDATE users SET roles = \?, status = \?, requested_role = \?, approved_at = \?, approved_by = \? WHERE id = \?/i.test(sql)) {
      const [roles, status, requested_role, approved_at, approved_by, id] = this.binds as [string, string, string | null, string | null, string | null, string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) Object.assign(row, { roles, status, requested_role, approved_at, approved_by });
      return { success: true };
    }

    if (/^UPDATE users SET password_hash = \?, mfa_required = \? WHERE id = \?/i.test(sql)) {
      const [passwordHash, mfaRequired, userId] = this.binds as [string, number, string];
      const row = this.db.users.find(user => user.id === userId);
      if (row) { row.password_hash = passwordHash; row.mfa_required = mfaRequired; }
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }

    if (/^UPDATE users SET password_hash = \? WHERE id = \?/i.test(sql)) {
      const [password_hash, id] = this.binds as [string, string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) row.password_hash = password_hash;
      return { success: true };
    }

    if (/^UPDATE users SET mfa_last_counter = \? WHERE id = \? AND mfa_secret = \?/i.test(sql)) {
      const [counter, id, secret] = this.binds as [number, string, string];
      const row = this.db.users.find(user => user.id === id && user.mfa_secret === secret && (user.mfa_last_counter == null || user.mfa_last_counter < counter));
      if (row) row.mfa_last_counter = counter;
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }
    if (/^UPDATE users SET mfa_secret = \?, mfa_last_counter = NULL WHERE id = \?/i.test(sql)) {
      const [secret, id] = this.binds as [string, string];
      const row = this.db.users.find(user => user.id === id);
      if (row) { row.mfa_secret = secret; row.mfa_last_counter = null; }
      return { success: true };
    }

    if (/^UPDATE users SET mfa_secret = \? WHERE id = \?/i.test(sql)) {
      const [mfa_secret, id] = this.binds as [string, string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) row.mfa_secret = mfa_secret;
      return { success: true };
    }

    if (/^UPDATE users SET mfa_enabled_at = \? WHERE id = \?/i.test(sql)) {
      const [mfa_enabled_at, id] = this.binds as [string, string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) row.mfa_enabled_at = mfa_enabled_at;
      return { success: true };
    }

    if (/^UPDATE users SET mfa_secret = NULL, mfa_enabled_at = NULL WHERE id = \?/i.test(sql)) {
      const [id] = this.binds as [string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) {
        row.mfa_secret = null;
        row.mfa_enabled_at = null;
      }
      return { success: true };
    }

    if (/^DELETE FROM mfa_recovery_codes WHERE user_id = \?/i.test(sql)) {
      const [user_id] = this.binds as [string];
      this.db.mfaRecoveryCodes = this.db.mfaRecoveryCodes.filter((c) => c.user_id !== user_id);
      return { success: true };
    }

    if (/^INSERT INTO mfa_recovery_codes/i.test(sql)) {
      const [id, user_id, code_hash, created_at] = this.binds as [string, string, string, string];
      this.db.mfaRecoveryCodes.push({ id, user_id, code_hash, used_at: null, created_at });
      return { success: true };
    }

    if (/^UPDATE mfa_recovery_codes SET used_at = \? WHERE id = \?/i.test(sql)) {
      const [used_at, id] = this.binds as [string, string];
      const row = this.db.mfaRecoveryCodes.find((c) => c.id === id);
      const redeemable = row && (!/AND used_at IS NULL/i.test(sql) || row.used_at === null);
      if (redeemable) row.used_at = used_at;
      return { success: true, meta: { changes: redeemable ? 1 : 0 } };
    }

    if (/^INSERT INTO sessions/i.test(sql)) {
      const [id, user_id, tenant_id, roles, created_at, expires_at] = this.binds as [string, string, string, string, string, string];
      this.db.sessions.push({ id, user_id, tenant_id, roles, created_at, expires_at, revoked_at: null });
      return { success: true };
    }

    if (/^UPDATE sessions SET signed_token = \? WHERE id = \? AND signed_token IS NULL/i.test(sql)) {
      const [token, id] = this.binds as [string, string];
      const row = this.db.sessions.find(s => s.id === id && s.signed_token == null);
      if (row) row.signed_token = token;
      return { success: true, meta: { changes: row ? 1 : 0 } } as D1Result;
    }
    if (/^UPDATE sessions SET revoked_at = \? WHERE id = \?/i.test(sql)) {
      const [revoked_at, id] = this.binds as [string, string];
      const row = this.db.sessions.find((s) => s.id === id);
      if (row) row.revoked_at = revoked_at;
      return { success: true };
    }

    // The "keep one" form must be tested first -- it also matches the broader pattern below, and
    // matching that one instead would revoke the caller's own session too.
    if (/^UPDATE sessions SET revoked_at = \? WHERE user_id = \? AND revoked_at IS NULL AND id != \?/i.test(sql)) {
      const [revoked_at, user_id, keepId] = this.binds as [string, string, string];
      for (const row of this.db.sessions.filter((s) => s.user_id === user_id && !s.revoked_at && s.id !== keepId)) row.revoked_at = revoked_at;
      return { success: true };
    }

    if (/^UPDATE sessions SET revoked_at = \? WHERE user_id = \? AND revoked_at IS NULL/i.test(sql)) {
      const [revoked_at, user_id] = this.binds as [string, string];
      for (const row of this.db.sessions.filter((s) => s.user_id === user_id && !s.revoked_at)) row.revoked_at = revoked_at;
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

    // Must precede the generic revoked_at branch -- the bulk form binds (revoked_at, user_id),
    // not (revoked_at, id), so matching the narrower pattern second would revoke nothing.
    if (/^UPDATE api_keys SET revoked_at = \? WHERE created_by_user_id = \?/i.test(sql)) {
      const [revoked_at, user_id] = this.binds as [string, string];
      for (const row of this.db.apiKeys.filter((k) => k.created_by_user_id === user_id && !k.revoked_at)) {
        row.revoked_at = revoked_at;
      }
      return { success: true };
    }

    if (/^UPDATE api_keys SET revoked_at/i.test(sql)) {
      const [revoked_at, id] = this.binds as [string, string];
      const row = this.db.apiKeys.find((k) => k.id === id);
      if (row) row.revoked_at = revoked_at;
      return { success: true };
    }

    if (/^UPDATE api_keys SET last_used_at = \? WHERE id = \?/i.test(sql)) {
      const [last_used_at, id] = this.binds as [string, string];
      const row = this.db.apiKeys.find((k) => k.id === id);
      if (row) row.last_used_at = last_used_at;
      return { success: true };
    }

    if (/^INSERT INTO login_attempts/i.test(sql)) {
      const [email, failed_count, locked_until, updated_at] = this.binds as [string, number, string | null, string];
      this.db.loginAttempts.push({ email, failed_count, locked_until, updated_at });
      return { success: true };
    }

    if (/^UPDATE login_attempts SET failed_count = \?, locked_until = \?, updated_at = \? WHERE email = \?/i.test(sql)) {
      const [failed_count, locked_until, updated_at, email] = this.binds as [number, string | null, string, string];
      const row = this.db.loginAttempts.find((a) => a.email === email);
      if (row) Object.assign(row, { failed_count, locked_until, updated_at });
      return { success: true };
    }

    if (/^DELETE FROM login_attempts WHERE email IN \((\?(, )?)+\)$/i.test(sql)) {
      const keys = new Set(this.binds as string[]);
      const before = this.db.loginAttempts.length;
      this.db.loginAttempts = this.db.loginAttempts.filter((a) => !keys.has(a.email));
      return { success: true, meta: { changes: before - this.db.loginAttempts.length } };
    }

    if (/^DELETE FROM login_attempts WHERE email = \?/i.test(sql)) {
      const [email] = this.binds as [string];
      const before = this.db.loginAttempts.length;
      this.db.loginAttempts = this.db.loginAttempts.filter((a) => a.email !== email);
      return { success: true, meta: { changes: before - this.db.loginAttempts.length } };
    }

    // Email verification tokens: same lifecycle as password reset tokens, own table.
    if (/^UPDATE email_verification_tokens SET used_at = \? WHERE user_id = \? AND used_at IS NULL/i.test(sql)) {
      const [used_at, user_id] = this.binds as [string, string];
      for (const row of this.db.emailVerificationTokens.filter((t) => t.user_id === user_id && !t.used_at)) row.used_at = used_at;
      return { success: true };
    }
    if (/^INSERT INTO email_verification_tokens/i.test(sql)) {
      const [id, user_id, token_hash, created_at, expires_at] = this.binds as [string, string, string, string, string];
      this.db.emailVerificationTokens.push({ id, user_id, token_hash, created_at, expires_at, used_at: null });
      return { success: true };
    }
    if (/^UPDATE email_verification_tokens SET used_at = \? WHERE id = \? AND used_at IS NULL AND expires_at > \?/i.test(sql)) {
      const [used_at, id, now] = this.binds as [string, string, string];
      const row = this.db.emailVerificationTokens.find((t) => t.id === id && !t.used_at && t.expires_at > now);
      if (row) row.used_at = used_at;
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }
    if (/^DELETE FROM email_verification_tokens WHERE user_id = \?$/i.test(sql)) {
      const before = this.db.emailVerificationTokens.length;
      this.db.emailVerificationTokens = this.db.emailVerificationTokens.filter((t) => t.user_id !== this.binds[0]);
      return { success: true, meta: { changes: before - this.db.emailVerificationTokens.length } };
    }
    if (/^DELETE FROM email_verification_tokens WHERE user_id IN \(SELECT id FROM users WHERE tenant_id = \?\)$/i.test(sql)) {
      const ids = new Set(this.db.users.filter((u) => u.tenant_id === this.binds[0]).map((u) => u.id));
      const before = this.db.emailVerificationTokens.length;
      this.db.emailVerificationTokens = this.db.emailVerificationTokens.filter((t) => !ids.has(t.user_id));
      return { success: true, meta: { changes: before - this.db.emailVerificationTokens.length } };
    }
    if (/^UPDATE users SET email_verify_required = 0, email_verified_at = COALESCE\(email_verified_at, \?\) WHERE id = \?/i.test(sql)) {
      const [at, id] = this.binds as [string, string];
      const row = this.db.users.find((u) => u.id === id);
      if (row) { row.email_verify_required = 0; row.email_verified_at = row.email_verified_at ?? at; }
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }
    if (/^UPDATE sessions SET revoked_at = \? WHERE id = \? AND revoked_at IS NULL$/i.test(sql)) {
      const [at, id] = this.binds as [string, string];
      const row = this.db.sessions.find((r) => r.id === id && !r.revoked_at);
      if (row) row.revoked_at = at;
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }

    if (/^UPDATE password_reset_tokens SET used_at = \? WHERE user_id = \? AND used_at IS NULL/i.test(sql)) {
      const [used_at, user_id] = this.binds as [string, string];
      for (const row of this.db.passwordResetTokens.filter((t) => t.user_id === user_id && !t.used_at)) row.used_at = used_at;
      return { success: true };
    }

    if (/^INSERT INTO password_reset_tokens/i.test(sql)) {
      const [id, user_id, token_hash, created_at, expires_at] = this.binds as [string, string, string, string, string];
      this.db.passwordResetTokens.push({ id, user_id, token_hash, created_at, expires_at, used_at: null });
      return { success: true };
    }

    if (/^UPDATE password_reset_tokens SET used_at = \? WHERE id = \? AND used_at IS NULL AND expires_at > \?/i.test(sql)) {
      const [used_at, id, now] = this.binds as [string, string, string];
      const row = this.db.passwordResetTokens.find((t) => t.id === id && !t.used_at && t.expires_at > now);
      if (row) row.used_at = used_at;
      return { success: true, meta: { changes: row ? 1 : 0 } };
    }

    if (/^INSERT INTO settings_audit/i.test(sql)) {
      const [id, tenant_id, actor_user_id, actor_tenant_id, cross_tenant, changed_keys, ts] = this.binds as [
        string,
        string,
        string,
        string,
        number,
        string,
        string,
      ];
      this.db.settingsAudit.push({ id, tenant_id, actor_user_id, actor_tenant_id, cross_tenant, changed_keys, ts });
      return { success: true };
    }

    if (/^INSERT INTO tenant_settings/i.test(sql)) {
      const [tenant_id, settings, updated_at, updated_by] = this.binds as [string, string, string, string];
      this.db.tenantSettings.push({ tenant_id, settings, updated_at, updated_by });
      return { success: true };
    }

    if (/^UPDATE tenant_settings SET settings = \? WHERE tenant_id = \? AND settings = \?$/i.test(sql)) {
      const [settings, tenant, previous] = this.binds as [string, string, string];
      const row = this.db.tenantSettings.find((item) => item.tenant_id === tenant && item.settings === previous);
      if (row) row.settings = settings;
      return { success: true };
    }

    if (/^UPDATE tenant_settings SET settings = \?, updated_at = \?, updated_by = \? WHERE tenant_id = \?/i.test(sql)) {
      const [settings, updated_at, updated_by, tenant_id] = this.binds as [string, string, string, string];
      const row = this.db.tenantSettings.find((s) => s.tenant_id === tenant_id);
      if (row) Object.assign(row, { settings, updated_at, updated_by });
      return { success: true };
    }

    if (/^INSERT INTO inbound_email_attachments/i.test(sql)) {
      const [id, email_id, filename, content_type, size, r2_key, created_at] = this.binds as [
        string,
        string,
        string,
        string,
        number,
        string,
        string,
      ];
      this.db.inboundEmailAttachments.push({ id, email_id, filename, content_type, size, r2_key, created_at });
      return { success: true };
    }

    if (/^INSERT INTO inbound_email/i.test(sql)) {
      const [id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, body_text, body_html] = this.binds as [
        string,
        string | null,
        string,
        string | null,
        string | null,
        string,
        string | null,
        number,
        string,
        string | null,
        string | null,
      ];
      this.db.inboundEmail.push({ id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, body_text, body_html, forwarded_at: null });
      return { success: true };
    }

    if (/^UPDATE inbound_email SET forwarded_at = \? WHERE id = \?/i.test(sql)) {
      const [forwarded_at, id] = this.binds as [string, string];
      const row = this.db.inboundEmail.find((e) => e.id === id);
      if (row) row.forwarded_at = forwarded_at;
      return { success: true };
    }

    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();

    if (/^INSERT INTO login_attempts/i.test(sql) && /ON CONFLICT/i.test(sql)) {
      const [email, maxAttempts, deadline, updatedAt] = this.binds as [string, number, string, string];
      const existing = this.db.loginAttempts.find(row => row.email === email);
      const count = existing?.locked_until && existing.locked_until <= updatedAt ? 1 : (existing?.failed_count ?? 0) + 1;
      const row = { email, failed_count: count, locked_until: count >= maxAttempts ? deadline : null, updated_at: updatedAt };
      if (existing) Object.assign(existing, row); else this.db.loginAttempts.push(row);
      return { ...row } as unknown as T;
    }

    if (/^SELECT COUNT\(\*\) AS count FROM users/i.test(sql)) {
      return { count: this.db.users.length } as unknown as T;
    }
    if (/^SELECT id, tenant_id, roles FROM users WHERE id = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.id === this.binds[0]);
      return (row ? { id: row.id, tenant_id: row.tenant_id, roles: row.roles } : null) as T | null;
    }
    if (/^SELECT id, email FROM users WHERE id = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.id === this.binds[0]);
      return (row ? { id: row.id, email: row.email } : null) as T | null;
    }
    if (/^SELECT \* FROM tenant_deletions WHERE id = \?/i.test(sql)) {
      return (this.db.tenantDeletions.find((d) => d.id === this.binds[0]) ?? null) as T | null;
    }
    if (/^SELECT COUNT\(\*\) AS n FROM users WHERE tenant_id = \? AND id != \?/i.test(sql)) {
      return { n: this.db.users.filter((u) => u.tenant_id === this.binds[0] && u.id !== this.binds[1]).length } as unknown as T;
    }
    if (/^SELECT id FROM users WHERE email = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.email === this.binds[0]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT \* FROM users WHERE email = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.email === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM users WHERE id = \(SELECT user_id FROM sessions WHERE id = \?\)/i.test(sql)) {
      const owner = this.db.sessions.find((s) => s.id === this.binds[0])?.user_id;
      return (this.db.users.find((u) => u.id === owner) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM users WHERE id = \?/i.test(sql)) {
      const row = this.db.users.find((u) => u.id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM tenants WHERE id = \?/i.test(sql)) {
      const row = this.db.tenants.find((t) => t.id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM sessions WHERE id = \?/i.test(sql)) {
      const row = this.db.sessions.find((s) => s.id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM api_keys WHERE key_hash = \?/i.test(sql)) {
      const row = this.db.apiKeys.find((k) => k.key_hash === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM login_attempts WHERE email = \?/i.test(sql)) {
      const row = this.db.loginAttempts.find((a) => a.email === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM email_verification_tokens WHERE token_hash = \?/i.test(sql)) {
      const row = this.db.emailVerificationTokens.find((t) => t.token_hash === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM password_reset_tokens WHERE token_hash = \?/i.test(sql)) {
      const row = this.db.passwordResetTokens.find((t) => t.token_hash === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT id FROM api_keys WHERE id = \? AND tenant_id = \? AND created_by_user_id = \?/i.test(sql)) {
      const row = this.db.apiKeys.find((k) => k.id === this.binds[0] && k.tenant_id === this.binds[1] && k.created_by_user_id === this.binds[2]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT id FROM api_keys WHERE id = \? AND tenant_id = \?/i.test(sql)) {
      const row = this.db.apiKeys.find((k) => k.id === this.binds[0] && k.tenant_id === this.binds[1]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT tenant_id FROM tenant_settings WHERE tenant_id = \?/i.test(sql)) {
      const row = this.db.tenantSettings.find((s) => s.tenant_id === this.binds[0]);
      return (row ? { tenant_id: row.tenant_id } : null) as T | null;
    }
    if (/^SELECT \* FROM tenant_settings WHERE tenant_id = \?/i.test(sql)) {
      const row = this.db.tenantSettings.find((s) => s.tenant_id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM inbound_email WHERE id = \?/i.test(sql)) {
      const row = this.db.inboundEmail.find((e) => e.id === this.binds[0]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM inbound_email_attachments WHERE id = \? AND email_id = \?/i.test(sql)) {
      const row = this.db.inboundEmailAttachments.find((a) => a.id === this.binds[0] && a.email_id === this.binds[1]);
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM mfa_recovery_codes WHERE user_id = \? AND code_hash = \? AND used_at IS NULL/i.test(sql)) {
      const row = this.db.mfaRecoveryCodes.find((c) => c.user_id === this.binds[0] && c.code_hash === this.binds[1] && !c.used_at);
      return (row as unknown as T) ?? null;
    }

    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();
    if (/^SELECT provider FROM setup_credentials/i.test(sql)) {
      const [tenant, owner] = this.binds;
      const results = this.db.setupCredentials
        .filter((row) => row.tenant_id === tenant && (row.owner === owner || (row.owner === "" && row.provider === "torq")))
        .map(({ provider }) => ({ provider }));
      return { results } as { results: T[] };
    }

    if (/^SELECT id, email FROM users WHERE tenant_id = \?/i.test(sql)) {
      return { results: this.db.users.filter((u) => u.tenant_id === this.binds[0]).map((u) => ({ id: u.id, email: u.email })) as unknown as T[] };
    }
    {
      const deletions = sql.match(/^SELECT \* FROM tenant_deletions (WHERE downstream_purged_at IS NULL )?ORDER BY deleted_at ASC$/i);
      if (deletions) {
        const rows = this.db.tenantDeletions.filter((d) => !deletions[1] || !d.downstream_purged_at).sort((a, b) => a.deleted_at.localeCompare(b.deleted_at));
        return { results: rows as unknown as T[] };
      }
    }

    // The real query is a LEFT JOIN + GROUP BY; what matters to callers is that an empty tenant
    // reports user_count 0 rather than being dropped, so the fake models that shape directly.
    if (/^SELECT t\.id, t\.name, t\.created_at, COUNT\(u\.id\) AS user_count FROM tenants t/i.test(sql)) {
      const rows = [...this.db.tenants]
        .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
        .map((tenant) => ({
          ...tenant,
          user_count: this.db.users.filter((user) => user.tenant_id === tenant.id).length,
        }));
      return { results: rows as unknown as T[] };
    }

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
          "mfa_required",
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
    if (/^SELECT id FROM sessions WHERE user_id = \? AND revoked_at IS NULL AND id != \?/i.test(sql)) {
      const results = this.db.sessions
        .filter((s) => s.user_id === this.binds[0] && !s.revoked_at && s.id !== this.binds[1])
        .map((s) => ({ id: s.id }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM settings_audit/i.test(sql)) {
      const scoped = sql.includes("WHERE tenant_id = ?")
        ? this.db.settingsAudit.filter((r) => r.tenant_id === this.binds[0])
        : [...this.db.settingsAudit];
      const limit = Number(this.binds[this.binds.length - 1]) || 100;
      return { results: [...scoped].reverse().slice(0, limit) as unknown as T[] };
    }
    if (/^SELECT \* FROM users ORDER BY created_at DESC/i.test(sql)) {
      return { results: [...this.db.users].sort((a, b) => b.created_at.localeCompare(a.created_at)) as unknown as T[] };
    }
    if (/^SELECT \* FROM api_keys WHERE tenant_id = \?/i.test(sql)) {
      const results = this.db.apiKeys
        .filter((k) => k.tenant_id === this.binds[0])
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, forwarded_at FROM inbound_email ORDER BY rowid DESC LIMIT \?/i.test(sql)) {
      // Array push order already matches SQLite rowid insertion order -- just reverse it.
      const limit = this.binds[0] as number;
      const results = [...this.db.inboundEmail]
        .reverse()
        .slice(0, limit)
        .map(({ id, message_id, from_address, header_from_address, header_from_name, to_address, subject, raw_size, received_at, forwarded_at }) => ({
          id,
          message_id,
          from_address,
          header_from_address,
          header_from_name,
          to_address,
          subject,
          raw_size,
          received_at,
          forwarded_at,
        }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT email_id FROM inbound_email_attachments WHERE email_id IN \(/i.test(sql)) {
      const ids = new Set(this.binds as string[]);
      const results = this.db.inboundEmailAttachments.filter((a) => ids.has(a.email_id)).map((a) => ({ email_id: a.email_id }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM inbound_email_attachments WHERE email_id = \? ORDER BY rowid ASC/i.test(sql)) {
      const results = this.db.inboundEmailAttachments.filter((a) => a.email_id === this.binds[0]);
      return { results: results as unknown as T[] };
    }
    if (/^SELECT id FROM sessions WHERE user_id = \? AND revoked_at IS NULL AND expires_at > \? ORDER BY created_at DESC$/i.test(sql)) {
      const [userId, now] = this.binds as [string, string];
      // Insertion order breaks created_at ties (several sessions minted in the same millisecond).
      const rows = this.db.sessions
        .map((r, i) => ({ r, i }))
        .filter(({ r }) => r.user_id === userId && !r.revoked_at && r.expires_at > now)
        .sort((a, b) => (b.r.created_at === a.r.created_at ? b.i - a.i : b.r.created_at.localeCompare(a.r.created_at)));
      return { results: rows.map(({ r }) => ({ id: r.id })) as unknown as T[] };
    }
    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }
}

export class FakeD1 {
  tenants: TenantRow[] = [];
  users: UserRow[] = [];
  sessions: SessionRow[] = [];
  apiKeys: ApiKeyRow[] = [];
  loginAttempts: LoginAttemptRow[] = [];
  passwordResetTokens: PasswordResetTokenRow[] = [];
  emailVerificationTokens: PasswordResetTokenRow[] = [];
  tenantSettings: TenantSettingsRow[] = [];
  setupCredentials: Array<{ tenant_id: string; owner: string; provider: string; envelope: string }> = [];
  inboundEmail: InboundEmailRow[] = [];
  inboundEmailAttachments: InboundEmailAttachmentRow[] = [];
  mfaRecoveryCodes: MfaRecoveryCodeRow[] = [];
  settingsAudit: SettingsAuditRow[] = [];
  tenantDeletions: TenantDeletionRow[] = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }

  tenantHasPlatformAdmin(tenantId: string): boolean {
    return this.users.some((u) => u.tenant_id === tenantId && (JSON.parse(u.roles) as string[]).includes("admin"));
  }

  /** D1 runs a batch as one transaction. Here: every run() is started before any is awaited, and
   * run()'s body never awaits, so all of a batch's statements apply in one synchronous stretch that
   * no other request can interleave with -- the same guarantee, which concurrency tests rely on. */
  async batch(statements: FakeStatement[]) {
    return Promise.all(statements.map((statement) => statement.run()));
  }
}

/**
 * Minimal in-memory stand-in for the Workers R2 binding -- covers only what src/index.ts's
 * email() handler and attachment-download route actually call: put() and get(). Object bodies are
 * kept as Uint8Array and handed back as a Response-compatible ReadableStream via `.body` so
 * `new Response(object.body, ...)` in the real route works unchanged against this fake.
 */
export class FakeR2 {
  objects = new Map<string, Uint8Array>();

  async put(key: string, value: Uint8Array): Promise<void> {
    this.objects.set(key, value);
  }

  async get(key: string): Promise<{ body: ReadableStream } | null> {
    const value = this.objects.get(key);
    if (!value) return null;
    const bytes = value;
    return {
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(bytes);
          controller.close();
        },
      }),
    };
  }
}
