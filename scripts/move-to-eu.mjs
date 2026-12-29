#!/usr/bin/env node
/**
 * Moves the live D1 databases into the EU jurisdiction. D1 cannot change a database's region or
 * jurisdiction, so each one is copied into a new database. See docs/move-to-eu.md for the order.
 *
 *   node scripts/move-to-eu.mjs <prepare|copy|catch-up|status|rollback>
 *
 *   prepare   create the empty EU databases and mail bucket, and print their IDs. Safe to repeat.
 *   copy      freeze writes on every source, copy schema and rows, then verify every table.
 *   catch-up  copy rows that arrived in the live tables after the copy. Safe to repeat.
 *   status    say whether the sources are frozen and whether the tables still match.
 *   rollback  unfreeze the sources. Refused once a target has changes of its own.
 *
 * The freeze is a set of triggers on the source, so it holds for every Worker at once without a
 * deployment: reads keep working and writes fail. Live tables are left out of the freeze because a
 * failed write there loses data (inbound mail is dropped when it cannot be recorded).
 *
 * This repository is public, and so are its Actions logs. Rows hold password hashes, MFA seeds and
 * mail: never print a row, a count or an API error body. Rows are kept in memory, never on disk.
 */
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

/** [source name, source ID, live tables]. The target is the source name plus "-eu". */
export const MOVES = [
  ["auth", "5c1204c5-999b-4f07-946c-b0ce2015d439", ["inbound_email", "inbound_email_attachments"]],
  ["secops-portal", "0f79e7d8-421c-4ee3-b6f0-8ac08930b22b", []],
  ["secops", "b21fe546-a97e-4280-8347-ad5f2cf23406", []],
  ["council", "dcc63b38-3f88-4fee-960a-35ab4b210c62", []],
  ["automations", "85c8e259-6582-45cc-8895-1f67cd5ee333", []],
  ["operate", "fc7bcb91-9fe4-4021-b2c0-a5fba1bbcd22", []],
  ["code-api-code-db", "5a0fc787-d763-49a0-81bc-053cb4d1f071", []],
  ["spyshield", "fd3b26b2-7e74-4ee8-878d-a1243b2bd50c", []],
];
const BUCKET = "mail-attachments";

const PREFIX = "_move_freeze_";
const MARKER = "_d1_move";
const LONG = 200_000; // characters of one value sent per statement
const id = (name) => `"${name.replaceAll('"', '""')}"`;
const text = (value) => `'${value.replaceAll("'", "''")}'`;
const field = (name) => `value ->> ${text(`$."${name}"`)}`;

export function api(account, token) {
  return async (path, { method = "GET", body, headers = {}, retry = method === "GET" } = {}) => {
    for (let attempt = 1; ; attempt++) {
      let status = "none", parsed = null;
      try {
        const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`, {
          method, headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
          body: body === undefined ? undefined : JSON.stringify(body),
        });
        status = res.status;
        parsed = await res.json();
        if (res.ok && parsed.success) return parsed;
      } catch { /* a dropped connection: status stays as it was */ }
      const transient = status === "none" || status === 429 || status >= 500;
      if (!retry || !transient || attempt === 5) throw new Error(`Cloudflare API ${method} failed: HTTP ${status}, code ${parsed?.errors?.[0]?.code ?? "unknown"}`);
      await new Promise((r) => setTimeout(r, 2000 * 2 ** attempt));
    }
  };
}
/** Only statements that give the same result when repeated are retried. */
const repeatable = (sql) => /^(?:SELECT|PRAGMA|INSERT OR IGNORE|UPDATE \S+ SET \S+ = \S+ \|\| \? WHERE .* AND length\()/.test(sql);
export const d1 = (call, database) => async (sql, params = []) =>
  (await call(`/d1/database/${database}/query`, { method: "POST", body: { sql, params }, retry: repeatable(sql) })).result[0].results;

const objects = async (db) => (await db("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid"))
  .filter((o) => !/^(?:_cf_|sqlite_)/.test(o.tbl_name) && o.tbl_name !== MARKER);

async function describe(db) {
  const all = await objects(db);
  const tables = [];
  for (const { name, sql } of all.filter((o) => o.type === "table")) {
    const info = await db(`PRAGMA table_info(${id(name)})`);
    tables.push({ name, sql, cols: info.map((c) => c.name), keyed: /\)\s*WITHOUT\s+ROWID\s*$/i.test(sql),
      pk: info.filter((c) => c.pk).sort((a, b) => a.pk - b.pk).map((c) => c.name) });
  }
  return { all, tables, frozen: all.some((o) => o.type === "trigger" && o.name.startsWith(PREFIX)) };
}

/** Pages of a table in a stable order, sized so one response stays around 3 MB. */
async function* pages(db, table, select, { after = 0, upTo } = {}) {
  const width = table.cols.map((c) => `coalesce(length(CAST(${id(c)} AS BLOB)), 0)`).join(" + ");
  const [{ widest }] = await db(`SELECT max(${width}) AS widest FROM ${id(table.name)}`);
  const limit = Math.min(1000, Math.max(1, Math.floor(3_000_000 / ((widest ?? 0) + 40 * table.cols.length))));
  for (let offset = 0; ; offset += limit) {
    // Tables without a rowid are read by primary key and offset, which is stable while frozen.
    const rows = await db(table.keyed
      ? `SELECT ${select} FROM ${id(table.name)} ORDER BY ${table.pk.map(id).join(", ")} LIMIT ${limit} OFFSET ${offset}`
      : `SELECT rowid AS _rowid_copy, ${select} FROM ${id(table.name)} WHERE rowid > ${Number(after)}${upTo === undefined ? "" : ` AND rowid <= ${Number(upTo)}`} ORDER BY rowid LIMIT ${limit}`);
    if (rows.length) yield rows;
    if (rows.length < limit) return;
    if (!table.keyed) after = rows.at(-1)._rowid_copy;
  }
}

/** Inserts rows from one JSON parameter, which keeps each value's type and avoids the bind limit. */
async function insert(target, table, rows, withRowid) {
  const names = withRowid ? ["rowid", ...table.cols] : table.cols;
  const from = withRowid ? ["_rowid_copy", ...table.cols] : table.cols;
  const send = (batch) => target(`INSERT OR IGNORE INTO ${id(table.name)} (${names.map((n) => (n === "rowid" ? n : id(n))).join(", ")}) SELECT ${from.map(field).join(", ")} FROM json_each(?)`, [JSON.stringify(batch)]);
  let batch = [], size = 0;
  for (const row of rows) {
    const bytes = Buffer.byteLength(JSON.stringify(row));
    if (bytes > 800_000) {
      // Too big for one parameter once escaped: insert it short, then append the long values.
      const short = { ...row }, long = [];
      for (const col of table.cols) if (typeof row[col] === "string" && row[col].length > LONG) { short[col] = ""; long.push(col); }
      if (!withRowid || long.some((col) => table.pk.includes(col))) throw new Error(`table ${table.name} has a row too large to copy`);
      await send([short]);
      for (const col of long) {
        const chars = Array.from(row[col]); // whole characters, as SQLite's length() counts them
        for (let at = 0; at < chars.length; at += LONG) {
          await target(`UPDATE ${id(table.name)} SET ${id(col)} = ${id(col)} || ? WHERE rowid = ${Number(row._rowid_copy)} AND length(${id(col)}) = ${at}`, [chars.slice(at, at + LONG).join("")]);
        }
      }
      continue;
    }
    if (batch.length && size + bytes > 500_000) { await send(batch); batch = []; size = 0; }
    batch.push(row); size += bytes;
  }
  if (batch.length) await send(batch);
}

/** Digest of a table's contents, including each value's storage type. */
async function digest(db, table, upTo) {
  const hash = createHash("sha256");
  const select = table.cols.map((c, i) => `typeof(${id(c)}) AS t${i}, ${id(c)} AS v${i}`).join(", ");
  for await (const rows of pages(db, table, select, { upTo })) {
    for (const row of rows) hash.update(JSON.stringify([row._rowid_copy ?? null, ...table.cols.flatMap((_, i) => [row[`t${i}`], row[`v${i}`]])]) + "\n");
  }
  return hash.digest("hex");
}
const same = async (move, table, upTo) => {
  const [a, b] = await Promise.all([digest(move.source, table, upTo), digest(move.target, table, upTo)]);
  return a === b;
};

async function unfreeze(db) {
  for (const o of await objects(db)) if (o.type === "trigger" && o.name.startsWith(PREFIX)) await db(`DROP TRIGGER IF EXISTS ${id(o.name)}`);
}

async function check({ name, source, target, live }) {
  const { all, tables, frozen } = await describe(source);
  if (frozen) throw new Error(`${name} is already read-only: run status, then rollback before copying again`);
  for (const table of live) if (!tables.some((t) => t.name === table)) throw new Error(`${name} has no live table ${table}`);
  if ((await objects(target)).length) throw new Error(`the target for ${name} already has tables: it must be empty`);
  for (const { name: table, sql, cols, keyed } of tables) {
    if (/^CREATE\s+VIRTUAL|GENERATED\s+ALWAYS/i.test(sql) || (keyed && live.includes(table))) throw new Error(`table ${table} uses a feature this copy does not support`);
    const [found] = await source(`SELECT EXISTS (SELECT 1 FROM ${id(table)} WHERE ${cols.map((c) => `typeof(${id(c)}) = 'blob'`).join(" OR ")}) AS yes`);
    if (found.yes) throw new Error(`table ${table} holds binary values, which this copy does not support`);
  }
  return { all, tables };
}

async function transfer(move, { all, tables }) {
  const { name, source, target, live } = move;
  for (const { sql } of tables) await target(sql);
  await target(`CREATE TABLE ${MARKER} (table_name TEXT PRIMARY KEY, last_rowid INTEGER NOT NULL)`);
  const last = {};
  for (const table of tables) {
    last[table.name] = 0;
    for await (const rows of pages(source, table, table.cols.map(id).join(", "))) {
      await insert(target, table, rows, !table.keyed);
      if (!table.keyed) last[table.name] = rows.at(-1)._rowid_copy;
    }
    await target(`INSERT INTO ${MARKER} VALUES (${text(table.name)}, ${Number(last[table.name])})`);
  }
  // Indexes and the source's own triggers go on after the rows.
  for (const o of all) if (o.type !== "table") await target(o.sql);
  const bad = [];
  for (const table of tables) if (!(await same(move, table, live.includes(table.name) ? last[table.name] : undefined))) bad.push(table.name);
  if (bad.length) throw new Error(`${name}: these tables do not match: ${bad.join(", ")}`);
}

export async function copy(moves, log = console.log) {
  const plans = await Promise.all(moves.map(check));
  try {
    // Every source is frozen before any is read, so the copies are consistent with each other.
    await Promise.all(moves.map(async ({ source, live }, i) => {
      for (const { name } of plans[i].tables) if (!live.includes(name)) for (const op of ["INSERT", "UPDATE", "DELETE"]) {
        await source(`CREATE TRIGGER ${id(`${PREFIX}${name}_${op}`)} BEFORE ${op} ON ${id(name)} BEGIN SELECT RAISE(ABORT, 'database is moving, try again shortly'); END`);
      }
    }));
    log("Sources are read-only (live tables excepted).");
    const results = await Promise.allSettled(moves.map((move, i) => transfer(move, plans[i])));
    const failed = results.filter((r) => r.status === "rejected").map((r) => r.reason.message);
    if (failed.length) throw new Error(failed.join("; "));
  } catch (error) {
    await Promise.all(moves.map(({ source }) => unfreeze(source)));
    // check() proved the targets were empty, so everything in them came from this run.
    await Promise.allSettled(moves.map(async ({ target }) => {
      for (const o of (await target("SELECT name FROM sqlite_master WHERE type = 'table'"))) if (!/^(?:_cf_|sqlite_)/.test(o.name)) await target(`DROP TABLE ${id(o.name)}`);
    }));
    log("The copy failed, so every source accepts writes again and the targets were emptied.");
    throw error;
  }
  log(`Copied and verified ${moves.length} databases. The sources stay read-only until the Workers switch.`);
}

export async function catchUp(moves, log = console.log) {
  for (const { source, target, live } of moves) {
    if (!live.length) continue;
    const { tables } = await describe(source);
    for (const table of tables.filter((t) => live.includes(t.name))) {
      const [marker] = await target(`SELECT last_rowid FROM ${MARKER} WHERE table_name = ${text(table.name)}`);
      if (!marker) throw new Error(`no copy is recorded for ${table.name}`);
      // New rowids are assigned by the target: Workers may already have written there.
      for await (const rows of pages(source, table, table.cols.map(id).join(", "), { after: marker.last_rowid })) {
        for (const row of rows) {
          await insert(target, table, [row], false);
          await target(`UPDATE ${MARKER} SET last_rowid = ${Number(row._rowid_copy)} WHERE table_name = ${text(table.name)}`);
        }
      }
    }
  }
  log("Live tables are up to date.");
}

export async function status(moves, log = console.log) {
  return Promise.all(moves.map(async (move) => {
    const { tables, frozen } = await describe(move.source);
    const copied = (await objects(move.target)).length > 0;
    const changed = [];
    if (copied) for (const t of tables) if (!move.live.includes(t.name) && !(await same(move, t).catch(() => false))) changed.push(t.name);
    log(`${move.name}: source read-only: ${frozen ? "yes" : "no"}, copied: ${copied ? "yes" : "no"}${copied ? `, target differs: ${changed.length ? "yes" : "no"}` : ""}`);
    return { name: move.name, frozen, copied, changed };
  }));
}

export async function rollback(moves, log = console.log) {
  const states = await status(moves, () => {});
  if (states.some((s) => s.copied && s.changed.length)) throw new Error("a target has changed since the copy, so unfreezing the sources would lose those changes");
  await Promise.all(moves.map(({ source }) => unfreeze(source)));
  log("Every source accepts writes again.");
}

/** EU databases by name. A database outside the EU jurisdiction is never accepted as a target. */
async function targets(call) {
  const found = new Map();
  for (const [name] of MOVES) {
    const match = (await call(`/d1/database?name=${encodeURIComponent(`${name}-eu`)}&per_page=100`)).result.find((d) => d.name === `${name}-eu`);
    if (!match) continue;
    const { result } = await call(`/d1/database/${match.uuid}`);
    if (result.jurisdiction !== "eu") throw new Error(`${name}-eu is not in the EU jurisdiction`);
    found.set(name, result.uuid);
  }
  return found;
}

const EU = { "cf-r2-jurisdiction": "eu" };
/** Cloudflare sites close to Frankfurt, where the API Workers are pinned, and to the UK. */
const NEAR = new Set(["FRA", "AMS", "CDG", "BRU", "LUX", "DUS", "MUC", "STR", "BER", "HAM"]);

/**
 * Finds or creates one EU database near Frankfurt. D1 ignores location hints when a jurisdiction is
 * set and may pick anywhere in the EU, so a database that landed far away is replaced, but only
 * while it is completely empty.
 */
export async function settle(call, name, tries = 8) {
  const create = async () => (await call("/d1/database", { method: "POST", body: { name, jurisdiction: "eu" } })).result.uuid;
  let uuid = (await call(`/d1/database?name=${encodeURIComponent(name)}&per_page=100`)).result.find((d) => d.name === name)?.uuid ?? await create();
  for (let attempt = 1; ; attempt++) {
    const { result: [{ results, meta }] } = await call(`/d1/database/${uuid}/query`, { method: "POST", body: { sql: "SELECT count(*) AS n FROM sqlite_master WHERE name NOT LIKE '\\_cf\\_%' ESCAPE '\\'" }, retry: true });
    if (NEAR.has(meta.served_by_colo) || results[0].n !== 0 || attempt === tries) return { uuid, colo: meta.served_by_colo };
    const { result } = await call(`/d1/database/${uuid}`);
    if (!name.endsWith("-eu") || result.name !== name || result.jurisdiction !== "eu") throw new Error(`${name} is not one of this script's databases`);
    await call(`/d1/database/${uuid}`, { method: "DELETE" });
    uuid = await create();
  }
}

async function prepare(call) {
  for (const [name] of MOVES) console.log(`${name}-eu is served from ${(await settle(call, `${name}-eu`)).colo}`);
  for (const [name, uuid] of await targets(call)) console.log(`${name}-eu ${uuid}`);
  const buckets = (await call("/r2/buckets?per_page=1000", { headers: EU })).result.buckets;
  if (!buckets.some((b) => b.name === `${BUCKET}-eu`)) await call("/r2/buckets", { method: "POST", headers: EU, body: { name: `${BUCKET}-eu` } });
  console.log(`${BUCKET}-eu is ready.`);
  await oldBucketIsEmpty(call);
}
async function oldBucketIsEmpty(call) {
  const { result } = await call(`/r2/buckets/${BUCKET}/objects?per_page=1`);
  if (result.length) throw new Error(`${BUCKET} holds files, which this script does not copy: move them before relying on ${BUCKET}-eu`);
  console.log(`${BUCKET} is empty, so there are no files to move.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const phase = process.argv[2];
  const run = { copy, "catch-up": catchUp, status, rollback }[phase];
  if (!run && phase !== "prepare") { console.error("usage: move-to-eu.mjs <prepare|copy|catch-up|status|rollback>"); process.exit(2); }
  const call = api(process.env.CLOUDFLARE_ACCOUNT_ID, process.env.CLOUDFLARE_API_TOKEN);
  if (phase === "prepare") await prepare(call);
  else {
    const found = await targets(call);
    if (found.size !== MOVES.length) throw new Error("run prepare first: an EU database is missing");
    await run(MOVES.map(([name, from, live]) => ({ name, live, source: d1(call, from), target: d1(call, found.get(name)) })));
    if (phase === "catch-up") await oldBucketIsEmpty(call);
  }
}
