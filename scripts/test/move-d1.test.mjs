import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { catchUp, copy, rollback, status } from "../move-d1.mjs";

const quiet = () => {};
const LIVE = ["inbound"];
function open() {
  const db = new DatabaseSync(":memory:");
  const query = async (sql, params = []) => db.prepare(sql).all(...params).map((r) => ({ ...r }));
  return { db, query };
}
function seeded(rows = 250) {
  const s = open();
  s.db.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, note TEXT, loose);
    CREATE UNIQUE INDEX users_email ON users (lower(email));
    CREATE TABLE inbound (id TEXT PRIMARY KEY, body TEXT);
    CREATE TABLE empty_one (id TEXT PRIMARY KEY)`);
  const add = s.db.prepare("INSERT INTO users VALUES (?, ?, ?, ?, ?)");
  for (let i = 0; i < rows; i++) add.run(`u${i}`, `U${i}@example.com`, i, i % 3 ? `it's "quoted" \\ \n é 🙂 ${i}` : null, i % 2 ? String(i) : BigInt(i)); // a plain number would be stored as REAL
  s.db.exec("DELETE FROM users WHERE id = 'u7'"); // a rowid gap
  s.db.prepare("INSERT INTO inbound VALUES ('m1', ?)").run("x".repeat(600_000));
  s.db.exec("INSERT INTO inbound VALUES ('m2', 'two')");
  return s;
}
const all = (s, t) => s.db.prepare(`SELECT rowid, * FROM ${t} ORDER BY rowid`).all().map((r) => ({ ...r }));

test("copies every row and index with types intact, and freezes only the source", async () => {
  const a = seeded(), b = open();
  await copy(a.query, b.query, LIVE, quiet);
  for (const t of ["users", "inbound", "empty_one"]) assert.deepEqual(all(b, t), all(a, t));
  assert.throws(() => a.db.exec("INSERT INTO users (id, email) VALUES ('x', 'x')"), /moving/);
  assert.throws(() => a.db.exec("UPDATE users SET n = 1"), /moving/);
  assert.throws(() => a.db.exec("DELETE FROM users"), /moving/);
  a.db.exec("INSERT INTO inbound VALUES ('m3', 'mail still arrives')");
  b.db.exec("INSERT INTO users (id, email) VALUES ('x', 'x')");
  assert.throws(() => b.db.exec("INSERT INTO users (id, email) VALUES ('y', 'u1@EXAMPLE.com')"), /UNIQUE/);
});

test("catch-up brings over late mail once, beside rows the target already took", async () => {
  const a = seeded(), b = open();
  await copy(a.query, b.query, LIVE, quiet);
  a.db.exec("INSERT INTO inbound VALUES ('late1', 'a'), ('late2', 'b')");
  b.db.exec("INSERT INTO inbound VALUES ('new', 'written by the switched Worker')");
  await catchUp(a.query, b.query, LIVE, quiet);
  b.db.exec("DELETE FROM inbound WHERE id = 'late1'"); // deleted by its owner: must not come back
  await catchUp(a.query, b.query, LIVE, quiet);
  assert.deepEqual(all(b, "inbound").map((r) => r.id), ["m1", "m2", "new", "late2"]);
});

test("rollback unfreezes before the switch and is refused after it", async () => {
  const a = seeded(), b = open();
  await copy(a.query, b.query, LIVE, quiet);
  assert.deepEqual(await status(a.query, b.query, LIVE, quiet), { frozen: true, copied: true, changed: [] });
  b.db.exec("UPDATE users SET note = 'changed' WHERE id = 'u1'");
  await assert.rejects(rollback(a.query, b.query, LIVE, quiet), /would lose/);
  b.db.prepare("UPDATE users SET note = ? WHERE id = 'u1'").run(all(a, "users")[1].note);
  await rollback(a.query, b.query, LIVE, quiet);
  a.db.exec("UPDATE users SET n = 5 WHERE id = 'u1'");
});

test("a failed or corrupted copy unfreezes the source and reports no row content", async () => {
  for (const corrupt of [false, true]) {
    const a = seeded(), b = open();
    let inserts = 0;
    const flaky = async (sql, params) => {
      if (/^INSERT OR IGNORE INTO "users"/.test(sql) && ++inserts === 2) {
        if (!corrupt) throw new Error("D1 request failed: HTTP 500, code unknown");
        return [];
      }
      return b.query(sql, params);
    };
    await assert.rejects(copy(a.query, flaky, LIVE, quiet), (e) => !/example\.com/.test(e.message) && (corrupt ? /do not match: users/ : /HTTP 500/).test(e.message));
    a.db.exec("UPDATE users SET n = 1 WHERE id = 'u1'");
  }
});

test("refuses a target in use, binary values and unsupported tables before freezing", async () => {
  const used = open(); used.db.exec("CREATE TABLE t (id TEXT)");
  const blob = seeded(); blob.db.exec("INSERT INTO users VALUES ('b', 'b', 0, NULL, x'00ff')");
  const auto = open(); auto.db.exec("CREATE TABLE inbound (id INTEGER PRIMARY KEY AUTOINCREMENT)");
  const a = seeded();
  await assert.rejects(copy(a.query, used.query, LIVE, quiet), /empty database/);
  await assert.rejects(copy(blob.query, open().query, LIVE, quiet), /binary/);
  await assert.rejects(copy(auto.query, open().query, LIVE, quiet), /does not support/);
  a.db.exec("UPDATE users SET n = 1"); blob.db.exec("UPDATE users SET n = 1");
});
