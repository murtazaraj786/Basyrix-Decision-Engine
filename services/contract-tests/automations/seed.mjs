// Fixture identities for the automations contract suite, created with the TypeScript auth store.
// Every credential here is random per run and lives only in the temp work directory's local D1.

const HOUR = 3600;

export async function seedAuth(auth, db, { mldsaKey, hsSecret, targets }) {
  let n = 0;
  const tenant = async (name) => (await auth.createTenant(db, name)).id;
  const user = (tenant_id, roles, extra = {}) =>
    auth.createUser(db, { tenant_id, email: `u${++n}@contract.invalid`, password_hash: "not-a-real-hash", roles, ...extra });

  /** A session row plus the cookie value auth-api would set for it under `key`'s token profile. */
  async function session(u, key, { claimTtl = HOUR, rowTtl = HOUR, claims = {} } = {}) {
    const row = await auth.createSession(db, { user_id: u.id, tenant_id: u.tenant_id, roles: u.roles, ttlSeconds: rowTtl });
    const cookie = await auth.signSessionCookie(
      db,
      { sub: u.id, tenant_id: u.tenant_id, roles: u.roles, sid: row.id, exp: Math.floor(Date.now() / 1000) + claimTtl, ...claims },
      key
    );
    return { sid: row.id, cookie, header: `session=${encodeURIComponent(cookie)}` };
  }

  async function apiKey(label, tenant_id, roles, extra = {}) {
    const key = auth.generateApiKey();
    const record = await auth.createApiKey(db, { tenant_id, key_hash: await auth.hashApiKey(key), label, roles, ...extra });
    return { key, id: record.id };
  }

  const sql = (text, ...binds) => db.prepare(text).bind(...binds).run();
  const past = new Date(Date.now() - 60_000).toISOString();
  const future = new Date(Date.now() + 24 * HOUR * 1000).toISOString();

  const T = { a: await tenant("Tenant A"), b: await tenant("Tenant B"), ops: await tenant("Ops"), carry: await tenant("Carry"), system: "system" };

  const U = {
    custA: await user(T.a, ["customer"]),
    custB: await user(T.b, ["customer"]),
    admin: await user(T.ops, ["admin"]),
    demo: await user(T.a, ["demo"]),
    shield: await user(T.a, ["shield_atlas"]),
    multi: await user(T.a, ["shield_atlas", "atlas", "operate_approver"]),
    pending: await user(T.a, ["customer"], { status: "pending" }),
    disabled: await user(T.a, ["customer"], { status: "disabled" }),
    ghost: await user(T.a, ["customer"]),
    moved: await user(T.a, ["customer"]),
    carry: await user(T.carry, ["customer"]),
    system: await user(T.system, ["customer"]),
    keyOwnerDisabled: await user(T.a, ["customer"]),
    keyOwnerPending: await user(T.a, ["customer"]),
    keyOwnerGone: await user(T.a, ["customer"]),
    keyOwnerElsewhere: await user(T.b, ["customer"]),
  };

  // --- ML-DSA-87 profile: opaque `bxps_` handles backed by a signed envelope in the session row.
  const S = {
    custA: await session(U.custA, mldsaKey),
    custB: await session(U.custB, mldsaKey),
    admin: await session(U.admin, mldsaKey),
    demo: await session(U.demo, mldsaKey),
    shield: await session(U.shield, mldsaKey),
    multi: await session(U.multi, mldsaKey),
    pending: await session(U.pending, mldsaKey),
    disabled: await session(U.disabled, mldsaKey),
    ghost: await session(U.ghost, mldsaKey),
    moved: await session(U.moved, mldsaKey),
    system: await session(U.system, mldsaKey),
    revoked: await session(U.custA, mldsaKey),
    expiredRow: await session(U.custA, mldsaKey),
    unparseableExpiry: await session(U.custA, mldsaKey),
    expiredClaims: await session(U.custA, mldsaKey, { claimTtl: -60 }),
    rowTenantChanged: await session(U.custA, mldsaKey),
    rowUserChanged: await session(U.custA, mldsaKey),
    envelopeStripped: await session(U.custA, mldsaKey),
    badRoles: await session(U.custA, mldsaKey),
  };
  await auth.revokeSession(db, S.revoked.sid);
  await sql("UPDATE sessions SET expires_at = ? WHERE id = ?", past, S.expiredRow.sid);
  await sql("UPDATE sessions SET expires_at = ? WHERE id = ?", "not a date", S.unparseableExpiry.sid);
  await sql("UPDATE sessions SET tenant_id = ? WHERE id = ?", T.b, S.rowTenantChanged.sid);
  await sql("UPDATE sessions SET user_id = ? WHERE id = ?", U.custB.id, S.rowUserChanged.sid);
  await sql("UPDATE sessions SET signed_token = NULL WHERE id = ?", S.envelopeStripped.sid);
  await sql("UPDATE sessions SET roles = ? WHERE id = ?", "{not json", S.badRoles.sid);
  await sql("DELETE FROM users WHERE id = ?", U.ghost.id);
  await sql("UPDATE users SET tenant_id = ? WHERE id = ?", T.b, U.moved.id);
  // Same session id, a different 256-bit secret half: knowing the row is not knowing the cookie.
  const guessed = S.custA.cookie.replace(/\.[0-9a-f]{64}$/, "." + "0".repeat(64));
  S.guessedHandle = { header: `session=${guessed}` };
  S.unknownHandle = { header: `session=bxps_${crypto.randomUUID()}.${"ab".repeat(32)}` };

  // --- Pre-cutover profile (AUTH_TOKEN_PROFILE unset): the cookie is the HS256 JWT itself.
  const H = {
    custA: await session(U.custA, hsSecret),
    admin: await session(U.admin, hsSecret),
    demo: await session(U.demo, hsSecret),
    pending: await session(U.pending, hsSecret),
    disabled: await session(U.disabled, hsSecret),
    revoked: await session(U.custA, hsSecret),
    expiredRow: await session(U.custA, hsSecret),
    expiredClaims: await session(U.custA, hsSecret, { claimTtl: -60 }),
    rowTenantChanged: await session(U.custA, hsSecret),
    ghost: await session({ ...U.ghost }, hsSecret),
    wrongSecret: await session(U.custA, "a-different-signing-secret-of-enough-length-0123"),
    floatExp: await session(U.custA, hsSecret, { claims: { exp: Math.floor(Date.now() / 1000) + HOUR + 0.5 } }),
    rolesNotStrings: await session(U.custA, hsSecret, { claims: { roles: ["customer", 7] } }),
    missingSid: await session(U.custA, hsSecret, { claims: { sid: undefined } }),
    unknownSid: await session(U.custA, hsSecret, { claims: { sid: crypto.randomUUID() } }),
  };
  await auth.revokeSession(db, H.revoked.sid);
  await sql("UPDATE sessions SET expires_at = ? WHERE id = ?", past, H.expiredRow.sid);
  await sql("UPDATE sessions SET tenant_id = ? WHERE id = ?", T.b, H.rowTenantChanged.sid);
  const [h, p, s] = H.custA.cookie.split(".");
  H.tampered = { header: `session=${h}.${p}.${s[0] === "A" ? "B" : "A"}${s.slice(1)}` };
  H.twoParts = { header: `session=${h}.${p}` };
  H.mfaToken = { header: `session=${await auth.signMfaChallenge(U.custA.id, hsSecret)}` };
  // The same claims and signature, with whitespace inside the signature: atob() ignores it.
  H.spacedSignature = { header: `session=${h}.${p}.${encodeURIComponent(s.slice(0, 10) + " " + s.slice(10))}` };

  // --- API keys.
  const K = {
    custA: await apiKey("cust-a", T.a, ["customer"], { created_by_user_id: U.custA.id }),
    custB: await apiKey("cust-b", T.b, ["customer"], { created_by_user_id: U.custB.id }),
    admin: await apiKey("admin", T.ops, ["admin"], { created_by_user_id: U.admin.id }),
    carry: await apiKey("carry", T.carry, ["customer"], { created_by_user_id: U.carry.id }),
    legacyCustomer: await apiKey("legacy", T.a, ["customer"]),
    legacyAdmin: await apiKey("legacy-admin", T.ops, ["admin"]),
    legacyScoped: await apiKey("legacy-scoped", T.a, ["customer"], { scopes: ["automation:read"] }),
    runOnly: await apiKey("run-only", T.a, ["customer"], { created_by_user_id: U.custA.id, scopes: ["automation:execute"] }),
    readOnly: await apiKey("read-only", T.a, ["customer"], { created_by_user_id: U.custA.id, scopes: ["automation:read"] }),
    writeScope: await apiKey("write-scope", T.a, ["customer"], { created_by_user_id: U.custA.id, scopes: ["automation:execute", "automation:read", "automation:write"] }),
    otherSurface: await apiKey("other-surface", T.a, ["customer"], { created_by_user_id: U.custA.id, scopes: ["secops:read"] }),
    emptyScopes: await apiKey("empty-scopes", T.a, ["customer"], { created_by_user_id: U.custA.id, scopes: [] }),
    // Owner was demoted to `demo` after minting: the key is clamped to what demo still holds.
    clampedToRead: await apiKey("clamped", T.a, ["customer"], { created_by_user_id: U.demo.id, scopes: ["automation:execute", "automation:read"] }),
    clampedToNothing: await apiKey("clamped-out", T.a, ["customer"], { created_by_user_id: U.shield.id, scopes: ["automation:write"] }),
    unscopedDemotedOwner: await apiKey("demoted-owner", T.a, ["customer"], { created_by_user_id: U.demo.id }),
    revoked: await apiKey("revoked", T.a, ["customer"], { created_by_user_id: U.custA.id }),
    expired: await apiKey("expired", T.a, ["customer"], { created_by_user_id: U.custA.id, expires_at: past }),
    unparseableExpiry: await apiKey("bad-expiry", T.a, ["customer"], { created_by_user_id: U.custA.id, expires_at: "soon" }),
    notYetExpired: await apiKey("future-expiry", T.a, ["customer"], { created_by_user_id: U.custA.id, expires_at: future }),
    ownerDisabled: await apiKey("owner-disabled", T.a, ["customer"], { created_by_user_id: U.keyOwnerDisabled.id }),
    ownerPending: await apiKey("owner-pending", T.a, ["customer"], { created_by_user_id: U.keyOwnerPending.id }),
    ownerGone: await apiKey("owner-gone", T.a, ["customer"], { created_by_user_id: U.keyOwnerGone.id }),
    ownerElsewhere: await apiKey("owner-elsewhere", T.a, ["customer"], { created_by_user_id: U.keyOwnerElsewhere.id }),
    neverUsed: await apiKey("never-used", T.a, ["customer"], { created_by_user_id: U.custA.id }),
    touch: {},
  };
  for (const target of targets) K.touch[target] = await apiKey(`touch-${target}`, T.a, ["customer"], { created_by_user_id: U.custA.id });
  await sql("UPDATE api_keys SET revoked_at = ? WHERE id = ?", past, K.revoked.id);
  await sql("UPDATE users SET status = 'disabled' WHERE id = ?", U.keyOwnerDisabled.id);
  await sql("UPDATE users SET status = 'pending' WHERE id = ?", U.keyOwnerPending.id);
  await sql("DELETE FROM users WHERE id = ?", U.keyOwnerGone.id);

  const ids = Object.fromEntries(Object.entries(U).map(([name, u]) => [name, u.id]));
  return { tenants: T, users: ids, mldsa: S, hs: H, keys: K };
}

/** The table layout production had before `tenant_id` was added by ALTER (so it is the last column). */
export async function seedLegacyAutomations(db) {
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS saved_workflows (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, trigger_event TEXT NOT NULL,
    workflow TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`
  ).run();
  await db.prepare(
    `CREATE TABLE IF NOT EXISTS workflow_runs (
    id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, ts TEXT NOT NULL,
    halted INTEGER NOT NULL, summary TEXT NOT NULL)`
  ).run();
  await db
    .prepare("INSERT INTO saved_workflows (id, name, trigger_event, workflow, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind("legacy-wf", "Legacy", "{}", '{ "steps" : [ 1.0, 2 ] }', "2025-01-01T00:00:00.000Z", "2025-01-02T00:00:00.000Z")
    .run();
  await db
    .prepare("INSERT INTO workflow_runs (id, workflow_id, ts, halted, summary) VALUES (?, ?, ?, ?, ?)")
    .bind("legacy-run", "legacy-wf", "2025-01-03T00:00:00.000Z", 2, "old run")
    .run();
}
