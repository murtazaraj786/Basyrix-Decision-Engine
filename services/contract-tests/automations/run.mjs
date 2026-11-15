#!/usr/bin/env node
// Contract suite for automations-api. One set of HTTP scenarios judges both implementations:
//
//   node automations/run.mjs                  TypeScript, then Rust, on the same local D1, and
//                                             the two transcripts must be identical
//   node automations/run.mjs --target ts      TypeScript only
//   node automations/run.mjs --target rust    Rust only (needs `worker-build --release` first)
//
// Options: --rust-dir <dir> (default rust/automations-api), --work-dir <dir> (default: a new temp
// directory, removed afterwards), --keep (leave the work directory), --filter <text> (scenario
// name contains), --transcript <file> (write the normalised transcripts as JSON).
//
// Everything generated (derived wrangler configs, D1 files, signing keys) lives in the work
// directory, outside the repository. The ML-DSA-87 private key never leaves this process.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deriveConfig, deployShape } from "../lib/config.mjs";
import { startServer } from "../lib/server.mjs";
import { withBindings } from "../lib/d1.mjs";
import { loadSharedAuth } from "../lib/auth-bundle.mjs";
import { rawRequest, makeNormalizer } from "../lib/http.mjs";
import { seedAuth, seedLegacyAutomations } from "./seed.mjs";
import { scenarios } from "./scenarios.mjs";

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
const rustDir = resolve(option("rust-dir", join(repoRoot, "rust", "automations-api")));
const workDir = option("work-dir") ? resolve(option("work-dir")) : mkdtempSync(join(tmpdir(), "basyrix-contract-"));
mkdirSync(workDir, { recursive: true });
const persistDir = join(workDir, "state");

const SOURCES = {
  ts: { toml: join(repoRoot, "services", "automations-api", "wrangler.toml"), main: join(repoRoot, "services", "automations-api", "src", "index.ts"), cwd: join(repoRoot, "services", "automations-api") },
  rust: { toml: join(rustDir, "wrangler.toml"), main: join(rustDir, "build", "index.js"), cwd: rustDir },
};
for (const target of targets) {
  if (!existsSync(SOURCES[target].main)) throw new Error(`${target}: ${SOURCES[target].main} does not exist${target === "rust" ? " (run worker-build --release in rust/automations-api first)" : ""}`);
}

// ---------------------------------------------------------------------------- keys and profiles
const b64 = (buffer) => Buffer.from(buffer).toString("base64");
async function mldsaPair() {
  const pair = await crypto.subtle.generateKey("ML-DSA-87", true, ["sign", "verify"]);
  const publicKey = b64(await crypto.subtle.exportKey("spki", pair.publicKey));
  const privateKey = b64(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  return { publicKey, privateKey };
}
const issuer = await mldsaPair();
const stranger = await mldsaPair();
const KID = "contract-suite-key";
const mldsaKey = { algorithm: "ML-DSA-87", kid: KID, publicKey: issuer.publicKey, privateKey: issuer.privateKey };
const hsSecret = b64(crypto.getRandomValues(new Uint8Array(32)));
const MLDSA = { AUTH_TOKEN_PROFILE: "ML-DSA-87", MLDSA_PUBLIC_KEY: issuer.publicKey, MLDSA_KEY_ID: KID };

/** Each profile is one server start: the env it runs with, and optionally a fixture database. */
const PROFILES = {
  mldsa: { vars: MLDSA },
  crossread: { vars: MLDSA },
  legacy: { vars: MLDSA, automationsDb: (target) => `contract-legacy-layout-${target}` },
  fresh: { vars: MLDSA, automationsDb: (target) => `contract-fresh-${target}` },
  hs256: { vars: { JWT_SIGNING_SECRET: hsSecret } },
  "mldsa-nokeys": { vars: { AUTH_TOKEN_PROFILE: "ML-DSA-87" } },
  "mldsa-bad-kid": { vars: { ...MLDSA, MLDSA_KEY_ID: "not a valid key id" } },
  "mldsa-bad-key": { vars: { ...MLDSA, MLDSA_PUBLIC_KEY: "AAAAAAAA" } },
  "mldsa-other-key": { vars: { ...MLDSA, MLDSA_PUBLIC_KEY: stranger.publicKey } },
  unconfigured: { vars: {} },
  "short-secret": { vars: { JWT_SIGNING_SECRET: "x".repeat(31) } },
  "unknown-profile": { vars: { AUTH_TOKEN_PROFILE: "HS256", JWT_SIGNING_SECRET: hsSecret } },
};
const MAIN_ORDER = ["mldsa", "legacy", "fresh", "hs256", "mldsa-nokeys", "mldsa-bad-kid", "mldsa-bad-key", "mldsa-other-key", "unconfigured", "short-secret", "unknown-profile"];

function configFor(target, profile) {
  const { vars, automationsDb } = PROFILES[profile];
  const out = join(workDir, `wrangler.${target}.${profile}.toml`);
  return deriveConfig(SOURCES[target].toml, out, {
    main: SOURCES[target].main,
    vars,
    databaseIds: automationsDb ? { AUTOMATIONS_DB: automationsDb(target) } : {},
  });
}

// ---------------------------------------------------------------------------- run state
const failures = [];
const transcripts = { ts: new Map(), rust: new Map() };
const dbFacts = { ts: {}, rust: {} };
const state = {};
let passed = 0;
let fixtures;

async function runProfile(target, profile) {
  const selected = scenarios.filter((s) => s.profile === profile && s.name.includes(filter));
  if (selected.length === 0) return;
  const server = await startServer({
    configPath: configFor(target, profile),
    persistDir,
    logPath: join(workDir, `server.${target}.log`),
    cwd: SOURCES[target].cwd,
  });
  try {
    for (const scenario of selected) {
      const id = `${profile} / ${scenario.name}`;
      const normalize = makeNormalizer();
      const send = (method, path, opts) => rawRequest(server.base, method, path, opts);
      const record = (label, value) => {
        const key = `${id} / ${label}`;
        assert.ok(!transcripts[target].has(key), `duplicate transcript label: ${key}`);
        transcripts[target].set(key, value);
      };
      const t = {
        target,
        other: target === "ts" ? "rust" : "ts",
        fx: fixtures,
        state,
        quiet: send,
        async call(label, method, path, opts) {
          const res = await send(method, path, opts);
          record(label, { status: res.status, headers: res.headers, body: normalize(res.text) });
          res.label = label;
          return res;
        },
        note: record,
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

/** What the implementation left in D1, read while no server holds the files. */
async function inspectDatabases(target) {
  const facts = dbFacts[target];
  await withBindings(configFor(target, "mldsa"), persistDir, async (env) => {
    facts.schemaVersion = await env.AUTOMATIONS_DB.prepare("SELECT name, version, applied_at FROM _schema_versions WHERE name = 'automations'").first();
    facts.authSchemaVersion = await env.AUTH_DB.prepare("SELECT name, version, applied_at FROM _schema_versions WHERE name = 'auth'").first();
    const used = await env.AUTH_DB.prepare("SELECT last_used_at FROM api_keys WHERE id = ?").bind(fixtures.keys.touch[target].id).first();
    const unused = await env.AUTH_DB.prepare("SELECT last_used_at FROM api_keys WHERE id = ?").bind(fixtures.keys.neverUsed.id).first();
    const rejected = await env.AUTH_DB.prepare("SELECT last_used_at FROM api_keys WHERE id = ?").bind(fixtures.keys.expired.id).first();
    facts.touch = { used: typeof used.last_used_at, usedIsIso: /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(used.last_used_at ?? ""), unused: unused.last_used_at, rejected: rejected.last_used_at };
    const carried = state.carry?.[target];
    if (carried) {
      facts.storedRow = await env.AUTOMATIONS_DB.prepare("SELECT typeof(name) AS name_type, name, trigger_event, workflow, typeof(tenant_id) AS tenant_type FROM saved_workflows WHERE id = ?").bind(carried.id).first();
      const { results } = await env.AUTOMATIONS_DB.prepare("SELECT typeof(halted) AS halted_type, halted, summary FROM workflow_runs WHERE workflow_id = ? ORDER BY ts").bind(carried.id).all();
      facts.storedRuns = results;
    }
    const gone = state.deletedWorkflow?.[target];
    if (gone) facts.orphanRuns = (await env.AUTOMATIONS_DB.prepare("SELECT COUNT(*) AS n FROM workflow_runs WHERE workflow_id = ?").bind(gone).first()).n;
  });
  for (const profile of ["legacy", "fresh"]) {
    await withBindings(configFor(target, profile), persistDir, async (env) => {
      const { results } = await env.AUTOMATIONS_DB.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\' AND name NOT LIKE 'sqlite%' ORDER BY name").all();
      const version = await env.AUTOMATIONS_DB.prepare("SELECT name, version FROM _schema_versions ORDER BY name").all();
      facts[`${profile}Schema`] = { tables: results, versions: version.results };
    });
  }
}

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

// ---------------------------------------------------------------------------- main
try {
  console.log(`work directory: ${workDir}`);
  if (targets.length === 2) {
    check("both", "wrangler.toml: the Rust Worker deploys with the same compat settings, D1 bindings, placement and vars", () =>
      assert.deepEqual(deployShape(SOURCES.rust.toml), deployShape(SOURCES.ts.toml)));
  }

  const auth = await loadSharedAuth(repoRoot, workDir);
  const seedConfig = configFor("ts", "mldsa");
  fixtures = await withBindings(seedConfig, persistDir, (env) => seedAuth(auth, env.AUTH_DB, { mldsaKey, hsSecret, targets: ["ts", "rust"] }));
  for (const target of targets) {
    await withBindings(configFor(target, "legacy"), persistDir, (env) => seedLegacyAutomations(env.AUTOMATIONS_DB));
  }
  console.log("seeded identities with services/shared/auth");

  for (const [index, target] of targets.entries()) {
    console.log(`\n== ${target} ==`);
    for (const profile of MAIN_ORDER) await runProfile(target, profile);
    if (filter) continue;
    await inspectDatabases(target);
    const facts = dbFacts[target];
    check(target, "db / an accepted API key is stamped last_used_at, a rejected or unused one is not", () =>
      assert.deepEqual(facts.touch, { used: "string", usedIsIso: true, unused: null, rejected: null }));
    check(target, "db / deleting a workflow deletes its runs", () => assert.equal(facts.orphanRuns, 0));
    check(target, "db / the schema version marker is recorded", () => assert.match(facts.schemaVersion?.version ?? "", /^[0-9a-f]{8}:4$/));
    if (index === 1) {
      const first = dbFacts[targets[0]];
      check(target, `db / the automations schema marker written by ${targets[0]} is untouched (no re-migration)`, () =>
        assert.deepEqual(facts.schemaVersion, first.schemaVersion));
      check(target, "db / the auth schema marker is untouched", () => assert.deepEqual(facts.authSchemaVersion, first.authSchemaVersion));
      await runProfile(target, "crossread");
    }
  }

  if (targets.length === 2 && !filter) {
    const [first, second] = targets;
    console.log(`\n== ${first} again: read what ${second} wrote ==`);
    await runProfile(first, "crossread");

    console.log("\n== comparison ==");
    const a = transcripts[first], b = transcripts[second];
    const differences = [];
    for (const key of new Set([...a.keys(), ...b.keys()])) {
      const left = JSON.stringify(a.get(key)), right = JSON.stringify(b.get(key));
      if (left !== right) differences.push(`${key}\n          ${first}: ${left}\n          ${second}: ${right}`);
    }
    check("both", `transcripts are identical (${a.size} recorded responses)`, () =>
      assert.equal(differences.length, 0, `${differences.length} responses differ:\n        ${differences.slice(0, 40).join("\n        ")}`));
    for (const fact of ["storedRow", "storedRuns", "legacySchema", "freshSchema"]) {
      check("both", `db / ${fact} is identical`, () => assert.deepEqual(dbFacts[second][fact], dbFacts[first][fact]));
    }
    check("both", "db / a fresh database and a migrated legacy database record the same schema version", () =>
      assert.deepEqual(dbFacts[first].freshSchema.versions, dbFacts[first].legacySchema.versions));
  }

  const transcriptPath = option("transcript");
  if (transcriptPath) {
    writeFileSync(resolve(transcriptPath), JSON.stringify(Object.fromEntries(Object.entries(transcripts).map(([k, v]) => [k, Object.fromEntries(v)])), null, 2));
  }
  if (process.argv.includes("--db-facts")) console.log(JSON.stringify(dbFacts, null, 2));
} finally {
  if (!keep && !option("work-dir")) {
    try { rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 }); } catch { /* temp dir: the OS cleans it up */ }
  }
}

console.log(`\n${passed} passed, ${failures.length} failed (targets: ${targets.join(", ")})`);
process.exit(failures.length === 0 ? 0 : 1);
