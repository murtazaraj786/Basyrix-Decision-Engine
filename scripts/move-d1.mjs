#!/usr/bin/env node
/**
 * Moves a D1 database to another region. D1 cannot change a database's region, so this copies it
 * into a new one. See docs/move-auth-database.md for the order to run things in.
 *
 *   node scripts/move-d1.mjs <copy|catch-up|status|rollback> <source id> <target id> [live tables]
 *
 *   copy      freeze writes on the source, copy schema and rows, then verify every table.
 *   catch-up  copy rows that arrived in the live tables after the copy. Safe to repeat.
 *   status    say whether the source is frozen and whether the tables still match.
 *   rollback  unfreeze the source. Refused once the target has rows of its own.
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

const PREFIX = "_move_freeze_";
const MARKER = "_d1_move";
const PAGE = 100;
const id = (name) => `"${name.replaceAll('"', '""')}"`;
const text = (value) => `'${value.replaceAll("'", "''")}'`;

export function d1(account, token, database) {
  return async (sql, params = []) => {
    const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/d1/database/${database}/query`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ sql, params }),
    });
    const body = await res.json().catch(() => null);
    if (!res.ok || !body?.success) throw new Error(`D1 request failed: HTTP ${res.status}, code ${body?.errors?.[0]?.code ?? "unknown"}`);
    return body.result[0].results;
  };
}

const objects = async (db) => (await db("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY rowid"))
  .filter((o) => !/^(?:_cf_|sqlite_)/.test(o.tbl_name) && o.tbl_name !== MARKER);
const tables = (all) => all.filter((o) => o.type === "table").map((o) => o.name);
const columns = async (db, table) => (await db(`PRAGMA table_info(${id(table)})`)).map((c) => c.name);

/** Rows after `after`, by rowid, in pages. */
async function* pages(db, table, cols, after = 0) {
  for (;;) {
    const rows = await db(`SELECT rowid AS _rowid_copy, ${cols.map(id).join(", ")} FROM ${id(table)} WHERE rowid > ${Number(after)} ORDER BY rowid LIMIT ${PAGE}`);
    if (!rows.length) return;
    yield rows;
    after = rows.at(-1)._rowid_copy;
  }
}

async function copyRows(source, target, table, after = 0) {
  const cols = await columns(source, table);
  let last = after;
  const insert = (rows) => target(
    // One JSON parameter keeps every value's type (null, integer, text) and avoids the bind limit.
    `INSERT OR IGNORE INTO ${id(table)} (rowid, ${cols.map(id).join(", ")}) SELECT ${["_rowid_copy", ...cols].map((c) => `value ->> ${text(`$."${c}"`)}`).join(", ")} FROM json_each(?)`,
    [JSON.stringify(rows)]
  );
  for await (const rows of pages(source, table, cols, after)) {
    let batch = [], size = 0;
    for (const row of rows) {
      const bytes = Buffer.byteLength(JSON.stringify(row));
      if (batch.length && size + bytes > 500_000) { await insert(batch); batch = []; size = 0; }
      batch.push(row); size += bytes;
    }
    await insert(batch);
    last = rows.at(-1)._rowid_copy;
  }
  return last;
}

/** Digest of a table's contents up to a rowid, including each value's storage type. */
async function digest(db, table, cols, upTo) {
  const hash = createHash("sha256");
  let after = 0;
  for (;;) {
    const rows = await db(`SELECT rowid AS _rowid_copy, ${cols.map((c, i) => `typeof(${id(c)}) AS t${i}, ${id(c)} AS v${i}`).join(", ")} FROM ${id(table)} WHERE rowid > ${after}${upTo === undefined ? "" : ` AND rowid <= ${Number(upTo)}`} ORDER BY rowid LIMIT ${PAGE}`);
    if (!rows.length) return hash.digest("hex");
    for (const row of rows) hash.update(JSON.stringify([row._rowid_copy, ...cols.flatMap((_, i) => [row[`t${i}`], row[`v${i}`]])]) + "\n");
    after = rows.at(-1)._rowid_copy;
  }
}

async function freeze(db, names) {
  for (const table of names) for (const op of ["INSERT", "UPDATE", "DELETE"]) {
    await db(`CREATE TRIGGER IF NOT EXISTS ${id(`${PREFIX}${table}_${op}`)} BEFORE ${op} ON ${id(table)} BEGIN SELECT RAISE(ABORT, 'database is moving, try again shortly'); END`);
  }
}
async function unfreeze(db) {
  for (const o of await objects(db)) if (o.type === "trigger" && o.name.startsWith(PREFIX)) await db(`DROP TRIGGER ${id(o.name)}`);
}

async function mismatches(source, target, frozen) {
  const bad = [];
  for (const table of frozen) {
    const cols = await columns(source, table);
    if (JSON.stringify(cols) !== JSON.stringify(await columns(target, table))
      || await digest(source, table, cols) !== await digest(target, table, cols)) bad.push(table);
  }
  return bad;
}

export async function copy(source, target, live, log = console.log) {
  const before = await objects(source);
  const names = tables(before);
  for (const table of live) if (!names.includes(table)) throw new Error(`live table ${table} does not exist on the source`);
  if (tables(await objects(target)).length) throw new Error("the target already has tables: use a new, empty database");
  for (const table of names) {
    const sql = before.find((o) => o.type === "table" && o.name === table).sql;
    if (/^CREATE\s+VIRTUAL|WITHOUT\s+ROWID|AUTOINCREMENT|GENERATED\s+ALWAYS/i.test(sql)) throw new Error(`table ${table} uses a feature this copy does not support`);
    const cols = await columns(source, table);
    const [found] = await source(`SELECT EXISTS (SELECT 1 FROM ${id(table)} WHERE ${cols.map((c) => `typeof(${id(c)}) = 'blob'`).join(" OR ")}) AS yes`);
    if (found.yes) throw new Error(`table ${table} holds binary values, which this copy does not support`);
  }
  const frozen = names.filter((t) => !live.includes(t));
  await freeze(source, frozen);
  log("Source is read-only (live tables excepted).");
  try {
    for (const o of before) if (o.type === "table") await target(o.sql);
    await target(`CREATE TABLE ${MARKER} (table_name TEXT PRIMARY KEY, last_rowid INTEGER NOT NULL)`);
    for (const table of names) {
      const last = await copyRows(source, target, table);
      await target(`INSERT INTO ${MARKER} VALUES (${text(table)}, ${Number(last)})`);
    }
    // Indexes and the source's own triggers go on after the rows.
    for (const o of before) if (o.type !== "table" && !o.name.startsWith(PREFIX)) await target(o.sql);
    const bad = await mismatches(source, target, frozen);
    for (const table of live) {
      const cols = await columns(source, table);
      const [{ last_rowid: last }] = await target(`SELECT last_rowid FROM ${MARKER} WHERE table_name = ${text(table)}`);
      if (await digest(source, table, cols, last) !== await digest(target, table, cols, last)) bad.push(table);
    }
    if (bad.length) throw new Error(`these tables do not match: ${bad.join(", ")}`);
  } catch (error) {
    await unfreeze(source);
    log("The copy failed, so the source accepts writes again. Nothing else changed.");
    throw error;
  }
  log(`Copied and verified ${names.length} tables. The source stays read-only until the Workers switch.`);
}

export async function catchUp(source, target, live, log = console.log) {
  for (const table of live) {
    const [marker] = await target(`SELECT last_rowid FROM ${MARKER} WHERE table_name = ${text(table)}`);
    if (!marker) throw new Error(`no copy is recorded for ${table}`);
    const cols = await columns(source, table);
    // New rowids are assigned by the target: Workers may already have written there.
    for await (const rows of pages(source, table, cols, marker.last_rowid)) {
      for (const row of rows) {
        const { _rowid_copy: rowid, ...values } = row;
        await target(`INSERT OR IGNORE INTO ${id(table)} (${cols.map(id).join(", ")}) SELECT ${cols.map((c) => `value ->> ${text(`$."${c}"`)}`).join(", ")} FROM json_each(?)`, [JSON.stringify([values])]);
        await target(`UPDATE ${MARKER} SET last_rowid = ${Number(rowid)} WHERE table_name = ${text(table)}`);
      }
    }
  }
  log("Live tables are up to date.");
}

const isFrozen = async (db) => (await objects(db)).some((o) => o.type === "trigger" && o.name.startsWith(PREFIX));

export async function status(source, target, live, log = console.log) {
  const frozen = await isFrozen(source);
  const names = tables(await objects(source));
  const copied = tables(await objects(target)).length > 0;
  const bad = copied ? await mismatches(source, target, names.filter((t) => !live.includes(t))) : [];
  log(`Source read-only: ${frozen ? "yes" : "no"}. Copied: ${copied ? "yes" : "no"}.${copied ? ` Target has changed since: ${bad.length ? "yes" : "no"}.` : ""}`);
  return { frozen, copied, changed: bad };
}

export async function rollback(source, target, live, log = console.log) {
  const { copied, changed } = await status(source, target, live, () => {});
  if (copied && changed.length) throw new Error("the target has changed since the copy, so unfreezing the source would lose those changes");
  await unfreeze(source);
  log("Source accepts writes again.");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [phase, from, to, live = ""] = process.argv.slice(2);
  const run = { copy, "catch-up": catchUp, status, rollback }[phase];
  const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
  if (!run || !uuid.test(from ?? "") || !uuid.test(to ?? "") || from === to) {
    console.error("usage: move-d1.mjs <copy|catch-up|status|rollback> <source id> <target id> [live,tables]");
    process.exit(2);
  }
  const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
  await run(d1(account, token, from), d1(account, token, to), live.split(",").filter(Boolean));
}
