// Fixture identities for the Basyrix Shield contract suite, created with the TypeScript auth store.
// Every credential here is random per run and lives only in the temp work directory's local D1.

export async function seedAuth(auth, db, mldsaKey) {
  let n = 0;
  const tenant = async (name) => (await auth.createTenant(db, name)).id;
  const user = (tenant_id, roles) => auth.createUser(db, { tenant_id, email: `s${++n}@contract.invalid`, password_hash: "not-a-real-hash", roles });

  /** A session row plus the cookie auth-api would set for it under the ML-DSA-87 profile. */
  async function session(u) {
    const row = await auth.createSession(db, { user_id: u.id, tenant_id: u.tenant_id, roles: u.roles, ttlSeconds: 3600 });
    const cookie = await auth.signSessionCookie(db, { sub: u.id, tenant_id: u.tenant_id, roles: u.roles, sid: row.id, exp: Math.floor(Date.now() / 1000) + 3600 }, mldsaKey);
    return { headers: { cookie: `session=${encodeURIComponent(cookie)}` } };
  }
  async function apiKey(label, u) {
    const key = auth.generateApiKey();
    await auth.createApiKey(db, { tenant_id: u.tenant_id, key_hash: await auth.hashApiKey(key), label, roles: u.roles, created_by_user_id: u.id });
    return { headers: { "x-api-key": key } };
  }

  const T = { free: await tenant("Free person"), pro: await tenant("Pro person"), a: await tenant("Business A"), b: await tenant("Business B"), ops: await tenant("Ops") };
  const U = {
    free: await user(T.free, ["spyshield"]),
    pro: await user(T.pro, ["spyshield_pro"]),
    bizA: await user(T.a, ["customer"]),
    bizB: await user(T.b, ["customer"]),
    admin: await user(T.ops, ["admin"]),
    // No Shield role at all.
    atlas: await user(T.a, ["atlas"]),
  };
  // Family Shield needs people, and each implementation needs its own (a person owns one circle).
  const family = {};
  for (const target of ["ts", "rust"]) {
    const ana = await user(await tenant(`Ana ${target}`), ["spyshield"]);
    const ben = await user(await tenant(`Ben ${target}`), ["spyshield"]);
    family[target] = { ana: await session(ana), ben: await session(ben), benKey: await apiKey(`ben-${target}`, ben), anaId: ana.id, benId: ben.id };
  }
  return {
    keys: {
      free: await apiKey("free", U.free),
      pro: await apiKey("pro", U.pro),
      bizA: await apiKey("biz-a", U.bizA),
      bizB: await apiKey("biz-b", U.bizB),
      admin: await apiKey("admin", U.admin),
      atlas: await apiKey("atlas", U.atlas),
    },
    sessions: { free: await session(U.free), pro: await session(U.pro) },
    family,
  };
}
