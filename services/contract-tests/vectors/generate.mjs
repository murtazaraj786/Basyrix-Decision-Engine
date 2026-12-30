#!/usr/bin/env node
// Writes the test vectors the Rust crates must pass, by running the production TypeScript:
//
//   rust/basyrix-auth/tests/vectors/auth.json        tokens, digests and permission decisions
//                                                    from services/shared/auth
//   rust/automations-api/tests/vectors/schema.json   the schema statements and fingerprint from
//                                                    services/automations-api/src/store.ts
//
//   rust/spyshield-api/tests/vectors/*.json          Basyrix Shield pure logic (detection, parsers,
//                                                    plans, validation, schema): see spyshield.mjs
//
//   node vectors/generate.mjs           rewrite the files (new random keys, so every token changes)
//   node vectors/generate.mjs --check   regenerate the deterministic parts (permissions, digests,
//                                       schema) and fail if the committed files differ
//
// The signing keys are generated here and discarded; only public keys and already-expired-by-design
// test tokens are written. Each token vector carries the clock (`now_ms`) it must be verified at.
import { build } from "esbuild";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadSharedAuth } from "../lib/auth-bundle.mjs";
import { spyshieldVectors } from "./spyshield.mjs";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const authPath = join(repoRoot, "rust", "basyrix-auth", "tests", "vectors", "auth.json");
const schemaPath = join(repoRoot, "rust", "automations-api", "tests", "vectors", "schema.json");
const spyshieldDir = join(repoRoot, "rust", "spyshield-api", "tests", "vectors");
const check = process.argv.includes("--check");
const workDir = mkdtempSync(join(tmpdir(), "basyrix-vectors-"));

/** A D1 stand-in that accepts everything and records what was run. */
function recordingDb() {
  const log = [];
  const statement = (sql, binds = []) => ({
    bind: (...values) => statement(sql, values),
    first: async () => null,
    all: async () => ({ results: [] }),
    run: async () => { log.push({ sql, binds }); return { success: true, meta: { changes: 1 } }; },
  });
  return { log, prepare: (sql) => statement(sql) };
}

try {
  const auth = await loadSharedAuth(repoRoot, workDir);

  // ------------------------------------------------------------------ deterministic: permissions
  const ROLES = ["admin", "tenant_admin", "mail", "customer", "shield_atlas", "enterprise_customer", "demo", "spyshield", "spyshield_pro", "operate", "operate_approver", "code", "code_approver", "atlas", "soc", "guest", "unknown-role"];
  const ROLE_SETS = [...ROLES.map((r) => [r]), [], ["customer", "mail"], ["customer", "operate"], ["shield_atlas", "atlas", "operate_approver"], ["demo", "soc"], ["guest", "admin"], ["operate_approver", "operate"]];
  const ACTIONS = ["read", "write", "execute", "deliberate", "approve"];
  const permissions = {
    surfaces: auth.ALL_SURFACES,
    actions: ACTIONS,
    roles: ROLE_SETS.map((roles) => ({
      roles,
      grants: auth.grantsForRoles(roles),
      // One string per surface, one character per action: "1" allowed, "0" denied.
      access: auth.ALL_SURFACES.map((surface) => ACTIONS.map((action) => (auth.canAccess(roles, surface, action) ? "1" : "0")).join("")),
      cross_tenant: auth.isCrossTenant(roles),
      business: auth.hasBusinessAccess(roles),
      manages_users: auth.canManageUsers(roles),
    })),
    expand: [["*:*"], ["automation:*"], ["*:read"], ["secops:write"], ["council:deliberate", "council:read"], ["operate:approve"], ["code:write"], ["code:execute"], ["atlas:execute"], ["nope:read", "atlas", ":read", "atlas:", "a:b:c", "automation:read:extra"], ["automation:execute", "automation:execute"], []]
      .map((requested) => ({ requested, grants: auth.expandGrants(requested) })),
    intersect: [
      [["automation:execute", "automation:read"], ["demo"]],
      [["automation:write"], ["shield_atlas"]],
      [["automation:execute"], ["customer"]],
      [["secops:read", "mail:read", "operate:approve"], ["operate_approver", "atlas"]],
      [["automation", "automation:", ":read", "automation:read:extra", ""], ["customer"]],
      [auth.grantsForRoles(["admin"]), ["tenant_admin"]],
      [auth.grantsForRoles(["customer"]), ["demo", "soc"]],
      [[], ["admin"]],
    ].map(([grants, ceilingRoles]) => ({ grants, ceiling_roles: ceilingRoles, result: auth.intersectGrants(grants, auth.grantsForRoles(ceilingRoles)) })),
  };

  // ------------------------------------------------------------------ deterministic: digests
  const digests = [];
  for (const input of ["", "tenant-a-key", "bxk_contract-vector-not-a-real-key", "café 中文 😀", "bxps_00000000-0000-4000-8000-000000000000." + "0".repeat(64), " leading and trailing "]) {
    digests.push({ input, sha256_hex: await auth.hashApiKey(input) });
  }

  // ------------------------------------------------------------------ deterministic: schema
  const storeBundle = join(workDir, "automations-store.mjs");
  await build({ entryPoints: [join(repoRoot, "services", "automations-api", "src", "store.ts")], outfile: storeBundle, bundle: true, format: "esm", platform: "neutral", target: "es2022", logLevel: "silent" });
  const store = await import(pathToFileURL(storeBundle).href);
  const db = recordingDb();
  await store.listWorkflows(db, "tenant");
  const marker = db.log.find((entry) => entry.sql.startsWith("INSERT OR REPLACE INTO _schema_versions"));
  const schema = {
    generated_by: "services/contract-tests/vectors/generate.mjs from services/automations-api/src/store.ts and services/shared/migrate.ts",
    name: marker.binds[0],
    version: marker.binds[1],
    // Every statement the migration runs, in order, ending with the version table and its marker.
    statements: db.log.map((entry) => entry.sql),
  };

  // ------------------------------------------------------------------ deterministic: Basyrix Shield
  const spyshield = await spyshieldVectors(repoRoot, workDir);
  const spyshieldText = (name) => JSON.stringify(spyshield[name], null, 1) + "\n";

  if (check) {
    const committedAuth = JSON.parse(readFileSync(authPath, "utf8"));
    const committedSchema = JSON.parse(readFileSync(schemaPath, "utf8"));
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const stale = [];
    if (!same(committedAuth.permissions, permissions)) stale.push("auth.json permissions");
    if (!same(committedAuth.digests, digests)) stale.push("auth.json digests");
    if (!same(committedSchema, schema)) stale.push("schema.json");
    for (const name of Object.keys(spyshield)) {
      let committed = "";
      try { committed = readFileSync(join(spyshieldDir, name), "utf8"); } catch { /* missing counts as stale */ }
      if (committed.replaceAll("\r\n", "\n") !== spyshieldText(name)) stale.push(`spyshield ${name}`);
    }
    if (stale.length) {
      console.error(`Vectors are stale (the TypeScript changed): ${stale.join(", ")}. Run: node vectors/generate.mjs, then port the change to Rust.`);
      process.exit(1);
    }
    console.log("Vectors match the TypeScript sources.");
    process.exit(0);
  }

  // ------------------------------------------------------------------ random: tokens
  const now_ms = Date.now();
  const exp = Math.floor(now_ms / 1000) + 3600;
  const claims = { sub: "user-1", tenant_id: "tenant-a", roles: ["customer", "mail"], sid: "11111111-2222-4333-8444-555555555555", exp };
  const b64 = (buffer) => Buffer.from(buffer).toString("base64");

  // HS256: the cookie is the JWT.
  const secret = b64(crypto.getRandomValues(new Uint8Array(32)));
  const otherSecret = b64(crypto.getRandomValues(new Uint8Array(32)));
  const good = await auth.signSession(claims, secret);
  const [h, p, s] = good.split(".");
  const hsCase = (name, token, valid) => ({ name, token, valid });
  const hs256 = {
    secret,
    now_ms,
    claims,
    cases: [
      hsCase("valid", good, true),
      hsCase("whitespace inside the signature", `${h}.${p}.${s.slice(0, 10)} ${s.slice(10)}`, true),
      hsCase("tampered signature", `${h}.${p}.${s[0] === "A" ? "B" : "A"}${s.slice(1)}`, false),
      hsCase("tampered payload", `${h}.${p.slice(0, -2)}${p.at(-2) === "A" ? "B" : "A"}${p.at(-1)}.${s}`, false),
      hsCase("signed with another secret", await auth.signSession(claims, otherSecret), false),
      hsCase("expired", await auth.signSession({ ...claims, exp: Math.floor(now_ms / 1000) }, secret), false),
      hsCase("expires one second from now", await auth.signSession({ ...claims, exp: Math.floor(now_ms / 1000) + 1 }, secret), true),
      hsCase("fractional exp", await auth.signSession({ ...claims, exp: exp + 0.5 }, secret), true),
      hsCase("exp as a string", await auth.signSession({ ...claims, exp: String(exp) }, secret), false),
      hsCase("no sid", await auth.signSession({ ...claims, sid: undefined }, secret), false),
      hsCase("roles not all strings", await auth.signSession({ ...claims, roles: ["customer", 7] }, secret), false),
      hsCase("roles not an array", await auth.signSession({ ...claims, roles: "customer" }, secret), false),
      hsCase("mfa challenge token", await auth.signMfaChallenge("user-1", secret), false),
      hsCase("two parts", `${h}.${p}`, false),
      hsCase("four parts", `${good}.x`, false),
      hsCase("empty", "", false),
    ],
  };

  // ML-DSA-87: the cookie is an opaque handle; the signed envelope is stored in the session row.
  const pair = await crypto.subtle.generateKey("ML-DSA-87", true, ["sign", "verify"]);
  const stranger = await crypto.subtle.generateKey("ML-DSA-87", true, ["sign", "verify"]);
  const key = { algorithm: "ML-DSA-87", kid: "vector-key", publicKey: b64(await crypto.subtle.exportKey("spki", pair.publicKey)), privateKey: b64(await crypto.subtle.exportKey("pkcs8", pair.privateKey)) };
  const sessions = recordingDb();
  const handle = await auth.signSessionCookie(sessions, claims, key);
  const envelope = sessions.log.find((entry) => entry.sql.startsWith("UPDATE sessions SET signed_token")).binds[0];
  const mldsa87 = {
    kid: key.kid,
    public_key: key.publicKey,
    other_public_key: b64(await crypto.subtle.exportKey("spki", stranger.publicKey)),
    now_ms,
    claims,
    // What auth-api sets as the cookie, and what it stores in sessions.signed_token for it.
    handle,
    signed_token: envelope,
    handle_sha256_hex: await auth.hashSecret(handle),
    // A correctly signed HS256 token must never verify under this profile.
    hs256_token: good,
  };

  mkdirSync(dirname(authPath), { recursive: true });
  mkdirSync(dirname(schemaPath), { recursive: true });
  writeFileSync(authPath, JSON.stringify({
    generated_by: "services/contract-tests/vectors/generate.mjs from services/shared/auth (TypeScript). Test material only: the signing keys were discarded.",
    permissions, digests, hs256, mldsa87,
  }, null, 1) + "\n");
  writeFileSync(schemaPath, JSON.stringify(schema, null, 1) + "\n");
  mkdirSync(spyshieldDir, { recursive: true });
  for (const name of Object.keys(spyshield)) writeFileSync(join(spyshieldDir, name), spyshieldText(name));
  console.log(`wrote ${authPath}\nwrote ${schemaPath}`);
} finally {
  rmSync(workDir, { recursive: true, force: true });
}
