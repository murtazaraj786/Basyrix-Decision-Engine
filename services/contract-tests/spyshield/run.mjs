#!/usr/bin/env node
// Contract suite for Basyrix Shield: spyshield-api and spyshield-business-api. One set of HTTP
// scenarios judges the TypeScript Workers and their Rust builds:
//
//   node spyshield/run.mjs                  TypeScript, then Rust, each on its own empty spyshield
//                                           database; the transcripts must be identical, each then
//                                           reads the database the other wrote, and the schemas
//                                           and stored rows are compared
//   node spyshield/run.mjs --target ts      TypeScript only
//   node spyshield/run.mjs --target rust    Rust only (needs `worker-build --release` in
//                                           rust/spyshield-api and rust/spyshield-business-api)
//
// Options: --work-dir <dir> (default: a new temp directory, removed afterwards), --keep, --filter
// <text> (scenario name contains), --transcript <file> (write the normalised transcripts as JSON).
//
// Everything generated (derived wrangler configs, D1 files, signing keys) lives in the work
// directory, outside the repository. The ML-DSA-87 private key never leaves this process.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deriveConfig, deployShape, readToml } from "../lib/config.mjs";
import { startServer } from "../lib/server.mjs";
import { withBindings } from "../lib/d1.mjs";
import { loadSharedAuth } from "../lib/auth-bundle.mjs";
import { rawRequest, makeNormalizer } from "../lib/http.mjs";
import { seedAuth } from "./seed.mjs";
import { SUITES } from "./scenarios.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..", "..");

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : fallback;
}
const targetArg = option("target", "both");
if (!["ts", "rust", "both"].includes(targetArg)) throw new Error("--target must be ts, rust or both");
const targets = targetArg === "both" ? ["ts", "rust"] : [targetArg];
const filter = option("filter", "");
const keep = process.argv.includes("--keep");
const workDir = option("work-dir") ? resolve(option("work-dir")) : mkdtempSync(join(tmpdir(), "basyrix-contract-"));
mkdirSync(workDir, { recursive: true });
const persistDir = join(workDir, "state");

const DIRS = { consumer: "spyshield-api", business: "spyshield-business-api" };
const source = (service, target) => {
  const dir = target === "ts" ? join(repoRoot, "services", DIRS[service]) : join(repoRoot, "rust", DIRS[service]);
  return { toml: join(dir, "wrangler.toml"), main: target === "ts" ? join(dir, "src", "index.ts") : join(dir, "build", "index.js"), cwd: dir };
};
for (const service of Object.keys(DIRS)) {
  for (const target of targets) {
    const { main } = source(service, target);
    if (!existsSync(main)) throw new Error(`${target}: ${main} does not exist${target === "rust" ? ` (run worker-build --release in rust/${DIRS[service]} first)` : ""}`);
  }
}

const b64 = (buffer) => Buffer.from(buffer).toString("base64");
const pair = await crypto.subtle.generateKey("ML-DSA-87", true, ["sign", "verify"]);
const KID = "contract-suite-key";
const mldsaKey = { algorithm: "ML-DSA-87", kid: KID, publicKey: b64(await crypto.subtle.exportKey("spki", pair.publicKey)), privateKey: b64(await crypto.subtle.exportKey("pkcs8", pair.privateKey)) };
const VARS = {
  AUTH_TOKEN_PROFILE: "ML-DSA-87",
  MLDSA_PUBLIC_KEY: mldsaKey.publicKey,
  MLDSA_KEY_ID: KID,
  JWT_SIGNING_SECRET: b64(crypto.getRandomValues(new Uint8Array(32))),
  // The portal is not running locally, so the link fails the same way for both implementations.
  SECOPS_INGEST_KEY: "contract-suite-ingest-key",
};

/** The config that runs `target`'s build of `service` on the spyshield database named `data`. */
function configFor(service, target, data) {
  const { toml, main } = source(service, target);
  const config = deriveConfig(toml, join(workDir, `wrangler.${service}.${target}.${data}.toml`), { main, vars: VARS, databaseIds: { SPYSHIELD_DB: `contract-spyshield-${data}` } });
  return config;
}

const failures = [];
const transcripts = { ts: new Map(), rust: new Map() };
const facts = { ts: {}, rust: {} };
let passed = 0;
let fixtures;

function check(target, id, work) {
  try {
    work();
    passed++;
    console.log(`  ok    ${target}  ${id}`);
  } catch (error) {
    failures.push({ target, id, error });
    console.log(`  FAIL  ${target}  ${id}\n        ${String(error.message).split("\n").join("\n        ")}`);
  }
}

async function runSuite(service, target, suite, data) {
  const selected = SUITES[suite].filter((s) => s.name.includes(filter));
  if (selected.length === 0) return;
  const { cwd } = source(service, target);
  const server = await startServer({ configPath: configFor(service, target, data), persistDir, logPath: join(workDir, `server.${service}.${target}.log`), cwd, healthPath: "/spyshield/health" });
  try {
    for (const scenario of selected) {
      const id = `${service} / ${suite === "crossread" ? "crossread / " : ""}${scenario.name}`;
      const normalize = makeNormalizer();
      const send = (method, path, opts) => rawRequest(server.base, method, path, opts);
      const record = (label, value) => {
        const key = `${id} / ${label}`;
        assert.ok(!transcripts[target].has(key), `duplicate transcript label: ${key}`);
        transcripts[target].set(key, value);
      };
      const t = {
        target, service, fx: fixtures, normalize, quiet: send, note: record,
        async call(label, method, path, opts) {
          const res = await send(method, path, opts);
          record(label, { status: res.status, headers: res.headers, body: normalize(res.text) });
          res.label = label;
          return res;
        },
      };
      try {
        await scenario.run(t);
        passed++;
        console.log(`  ok    ${target}  ${id}`);
      } catch (error) {
        failures.push({ target, id, error });
        console.log(`  FAIL  ${target}  ${id}\n        ${String(error.message).split("\n").join("\n        ")}`);
      }
    }
  } finally {
    await server.stop();
  }
}

/** What an implementation left in D1, read while no server holds the files. */
async function inspect(target) {
  for (const service of Object.keys(DIRS)) {
    await withBindings(configFor(service, target, `${service}-${target}`), persistDir, async (env) => {
      const db = env.SPYSHIELD_DB;
      const all = async (sql) => (await db.prepare(sql).all()).results;
      facts[target][service] = {
        schema: await all("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE '\\_cf%' ESCAPE '\\' AND name NOT LIKE 'sqlite%' ORDER BY type, name"),
        scans: await all("SELECT platform, source, verdict, score, typeof(score) AS score_type, families_json, device_json, artifacts_json, result_json, country, CASE WHEN subject LIKE 'api-key:%' THEN subject WHEN subject LIKE 'enrollment:%' THEN 'enrollment' ELSE 'person' END AS subject_kind, enrollment_id IS NOT NULL AS enrolled, typeof(retro_at) AS retro_type FROM scans ORDER BY created_at, id"),
        deliveries: await all("SELECT destination, ok, typeof(ok) AS ok_type, status, typeof(status) AS status_type, detail, kind, fail_streak, last_ok_at FROM enrollment_deliveries ORDER BY destination, detail"),
        enrollments: await all("SELECT label, webhook_url, forward_secops, typeof(forward_secops) AS forward_type, length(code_hash) AS hash_length, length(webhook_secret) AS secret_length, revoked_at IS NOT NULL AS revoked FROM enrollments ORDER BY label"),
        // Keys carry per-run user ids and salted hashes: compare their shape and their counters.
        limits: (await all("SELECT key, count, typeof(count) AS count_type FROM rate_limits"))
          .map((row) => ({ ...row, key: row.key.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, "<uuid>").replace(/^link:[0-9a-f]{64}$/, "link:<sha256>") }))
          .sort((a, b) => (a.key + a.count < b.key + b.count ? -1 : 1)),
        family: Object.fromEntries(await Promise.all(["family_circles", "family_members", "family_invites", "family_locations", "family_places", "family_place_state", "family_events"].map(async (table) => [table, (await db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first()).n]))),
      };
    });
  }
}

try {
  console.log(`work directory: ${workDir}`);
  if (targets.length === 2) {
    for (const service of Object.keys(DIRS)) {
      const [ts, rust] = [source(service, "ts").toml, source(service, "rust").toml];
      check("both", `${DIRS[service]} wrangler.toml: same compat settings, D1 bindings, placement and vars`, () => {
        const a=deployShape(ts), b=deployShape(rust);
        if(service==="consumer"){assert.equal(b.vars.ENDPOINT_MAINTENANCE_ONLY,"1");delete b.vars.ENDPOINT_MAINTENANCE_ONLY;}
        assert.deepEqual(b,a);
      });
      check("both", `${DIRS[service]} wrangler.toml: same service bindings and workers.dev setting, and isolated endpoint-only scheduling`, () => {
        const [a, b] = [readToml(ts), readToml(rust)];
        assert.deepEqual(b.services, a.services);
        assert.equal(b.workers_dev, a.workers_dev);
        if(service==="consumer") {
          assert.deepEqual(Object.keys(b.triggers),["crons"]);
          assert.deepEqual(b.triggers.crons,["* * * * *"]);
          assert.equal(b.vars.ENDPOINT_MAINTENANCE_ONLY,"1","minute cron must not run daily feeds");
        } else {
          assert.equal(b.triggers,undefined,"business Worker must not duplicate scheduled jobs");
        }
      });
    }
  }

  const auth = await loadSharedAuth(repoRoot, workDir);
  fixtures = await withBindings(configFor("consumer", "ts", "consumer-ts"), persistDir, (env) => seedAuth(auth, env.AUTH_DB, mldsaKey));
  console.log("seeded identities with services/shared/auth");

  for (const target of targets) {
    console.log(`\n== ${target} ==`);
    for (const service of Object.keys(DIRS)) await runSuite(service, target, service, `${service}-${target}`);
    if (!filter) await inspect(target);
  }

  if (targets.length === 2 && !filter) {
    console.log("\n== each reads what the other wrote ==");
    await runSuite("consumer", "ts", "crossread", "consumer-rust");
    await runSuite("consumer", "rust", "crossread", "consumer-ts");

    console.log("\n== comparison ==");
    const [a, b] = [transcripts.ts, transcripts.rust];
    const differences = [];
    for (const key of new Set([...a.keys(), ...b.keys()])) {
      const left = JSON.stringify(a.get(key)), right = JSON.stringify(b.get(key));
      if (left !== right) differences.push(`${key}\n          ts:   ${left}\n          rust: ${right}`);
    }
    check("both", `transcripts are identical (${a.size} recorded responses)`, () =>
      assert.equal(differences.length, 0, `${differences.length} responses differ:\n        ${differences.slice(0, 30).join("\n        ").slice(0, 12000)}`));
    for (const service of Object.keys(DIRS)) {
      for (const fact of Object.keys(facts.ts[service])) {
        check("both", `db / ${DIRS[service]} / ${fact} is identical`, () => assert.deepEqual(facts.rust[service][fact], facts.ts[service][fact]));
      }
    }
    check("both", "db / the schema is created (tables and indexes exist)", () => assert.ok(facts.ts.consumer.schema.length >= 15, `${facts.ts.consumer.schema.length} objects`));
  }

  const transcriptPath = option("transcript");
  if (transcriptPath) {
    writeFileSync(resolve(transcriptPath), JSON.stringify(Object.fromEntries(Object.entries(transcripts).map(([k, v]) => [k, Object.fromEntries(v)])), null, 2));
  }
} finally {
  if (!keep && !option("work-dir")) {
    try { rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 }); } catch { /* temp dir: the OS cleans it up */ }
  }
}

console.log(`\n${passed} passed, ${failures.length} failed (targets: ${targets.join(", ")})`);
process.exit(failures.length === 0 ? 0 : 1);
