import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { catchUp, copy, d1, rollback, settle, status } from "../move-to-eu.mjs";

const quiet = () => {};
function open() {
  const db = new DatabaseSync(":memory:");
  const query = async (sql, params = []) => {
    assert.ok(params.every((p) => Buffer.byteLength(p) <= 2_000_000), "D1 refuses values over 2 MB");
    return db.prepare(sql).all(...params).map((r) => ({ ...r }));
  };
  return { db, query };
}
function seeded(rows = 2300) {
  const s = open();
  s.db.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, r REAL, note TEXT, loose);
    CREATE UNIQUE INDEX users_email ON users (lower(email));
    CREATE TABLE inbound (id TEXT PRIMARY KEY, body TEXT);
    CREATE TABLE empty_one (id TEXT PRIMARY KEY);
    CREATE TABLE messages (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT);
    CREATE TABLE iocs (type TEXT NOT NULL, value TEXT NOT NULL, seen INTEGER, PRIMARY KEY (type, value)) WITHOUT ROWID;
    CREATE TRIGGER users_gone AFTER DELETE ON users BEGIN DELETE FROM inbound WHERE id = OLD.id; END`);
  const add = s.db.prepare("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)");
  for (let i = 0; i < rows; i++) add.run(`u${i}`, `U${i}@example.com`, i, i % 2 ? i / 7 : i, i % 3 ? `it's "quoted" \\ \n é 🙂 ${i}` : null, i % 2 ? String(i) : BigInt(i));
  s.db.exec("DELETE FROM users WHERE id = 'u7'"); // a rowid gap
  s.db.prepare("INSERT INTO inbound VALUES ('m1', ?)").run("x".repeat(600_000));
  s.db.exec("INSERT INTO inbound VALUES ('m2', 'two')");
  s.db.exec("INSERT INTO messages (body) VALUES ('a'), ('b'), ('c'); DELETE FROM messages WHERE seq = 2");
  // Escaping makes this far larger than one 2 MB parameter; emoji check that chunks never split a character.
  s.db.prepare("INSERT INTO messages (body) VALUES (?)").run('{"a":"🙂\\"é"},'.repeat(95_000));
  const ioc = s.db.prepare("INSERT INTO iocs VALUES (?, ?, ?)");
  for (let i = 0; i < 1100; i++) ioc.run(i % 2 ? "url" : "host", `v${i}`, i);
  return s;
}
const all = (s, t) => s.db.prepare(`SELECT * FROM ${t}`).all().map((r) => ({ ...r }));
const move = (a, b, target = b.query) => [{ name: "main", live: ["inbound"], source: a.query, target }];

test("copies every row, index and trigger with types intact, and freezes only the source", async () => {
  const a = seeded(), b = open();
  await copy(move(a, b), quiet);
  for (const t of ["users", "inbound", "empty_one", "messages", "iocs"]) assert.deepEqual(all(b, t), all(a, t));
  assert.deepEqual(b.db.prepare("SELECT rowid AS r FROM users").all(), a.db.prepare("SELECT rowid AS r FROM users").all());
  for (const sql of ["INSERT INTO users (id, email) VALUES ('x', 'x')", "UPDATE users SET n = 1", "DELETE FROM users", "DELETE FROM iocs"]) assert.throws(() => a.db.exec(sql), /moving/);
  a.db.exec("INSERT INTO inbound VALUES ('m3', 'mail still arrives')");
  b.db.exec("INSERT INTO users (id, email) VALUES ('m2', 'x'); DELETE FROM users WHERE id = 'm2'");
  assert.equal(all(b, "inbound").length, 1); // the source's own trigger works on the target
  assert.throws(() => b.db.exec("INSERT INTO users (id, email) VALUES ('y', 'u1@EXAMPLE.com')"), /UNIQUE/);
  b.db.exec("INSERT INTO messages (body) VALUES ('next')");
  assert.equal(all(b, "messages").at(-1).seq, 5);
});

test("catch-up brings over late mail once, beside rows the target already took", async () => {
  const a = seeded(5), b = open();
  await copy(move(a, b), quiet);
  a.db.exec("INSERT INTO inbound VALUES ('late1', 'a'), ('late2', 'b')");
  b.db.exec("INSERT INTO inbound VALUES ('new', 'written by the switched Worker')");
  await catchUp(move(a, b), quiet);
  b.db.exec("DELETE FROM inbound WHERE id = 'late1'"); // deleted by its owner: must not come back
  await catchUp(move(a, b), quiet);
  assert.deepEqual(all(b, "inbound").map((r) => r.id), ["m1", "m2", "new", "late2"]);
});

test("rollback unfreezes before the switch and is refused after it", async () => {
  const a = seeded(20), b = open();
  await copy(move(a, b), quiet);
  assert.deepEqual(await status(move(a, b), quiet), [{ name: "main", frozen: true, copied: true, changed: [] }]);
  await assert.rejects(copy(move(a, open()), quiet), /already read-only/);
  b.db.exec("UPDATE iocs SET seen = 99999 WHERE value = 'v1'");
  await assert.rejects(rollback(move(a, b), quiet), /would lose/);
  b.db.exec("UPDATE iocs SET seen = 1 WHERE value = 'v1'");
  await rollback(move(a, b), quiet);
  a.db.exec("UPDATE users SET n = 5 WHERE id = 'u1'");
});

test("one failed or corrupted copy unfreezes every source and reports no row content", async () => {
  for (const corrupt of [false, true]) {
    const a = seeded(), b = open(), other = seeded(10), fine = open();
    let inserts = 0;
    const flaky = async (sql, params) => {
      if (/^INSERT OR IGNORE INTO "users"/.test(sql) && ++inserts === 2) {
        if (!corrupt) throw new Error("Cloudflare API POST failed: HTTP 500, code unknown");
        return [];
      }
      return b.query(sql, params);
    };
    await assert.rejects(copy([...move(a, b, flaky), ...move(other, fine)], quiet), (e) => !/example\.com/.test(e.message) && (corrupt ? /do not match: users/ : /HTTP 500/).test(e.message));
    for (const s of [a, other]) s.db.exec("UPDATE users SET n = 1 WHERE id = 'u1'");
    await copy([...move(a, b), ...move(other, fine)], quiet); // the targets were emptied, so it can run again
  }
});

test("refuses a target in use and binary values before freezing anything", async () => {
  const used = open(); used.db.exec("CREATE TABLE t (id TEXT)");
  const blob = seeded(5); blob.db.exec("INSERT INTO users VALUES ('b', 'b', 0, 0, NULL, x'00ff')");
  const a = seeded(5);
  await assert.rejects(copy(move(a, used), quiet), /must be empty/);
  await assert.rejects(copy([...move(a, open()), ...move(blob, open())], quiet), /binary/);
  for (const s of [a, blob]) s.db.exec("UPDATE users SET n = 1");
});

test("only statements that are safe to repeat are retried", async () => {
  const seen = [];
  const db = d1(async (_, { body, retry }) => { seen.push([body.sql.split(" ").slice(0, 2).join(" "), retry]); return { result: [{ results: [{ widest: 0 }] }] }; }, "x");
  for (const sql of ["SELECT 1", "INSERT OR IGNORE INTO t VALUES (1)", 'UPDATE "t" SET "c" = "c" || ? WHERE rowid = 1 AND length("c") = 0', "INSERT INTO t VALUES (1)", "CREATE TABLE t (a)", "UPDATE t SET a = 1"]) await db(sql);
  assert.deepEqual(seen.map((s) => s[1]), [true, true, true, false, false, false]);
});

test("settle replaces only empty databases that landed far away", async () => {
  const run = async (colos, tables = 0, found = true) => {
    const log = [];
    let made = 0;
    const call = async (path, { method = "GET" } = {}) => {
      if (method === "DELETE") { log.push(path); return {}; }
      if (path.endsWith("/query")) return { result: [{ results: [{ n: tables }], meta: { served_by_colo: colos[made] } }] };
      if (method === "POST") { made++; return { result: { uuid: `db${made}` } }; }
      if (path.includes("?")) return { result: found ? [{ name: "x-eu", uuid: "db0" }] : [] };
      return { result: { name: "x-eu", jurisdiction: "eu" } };
    };
    return [await settle(call, "x-eu", 3), log];
  };
  assert.deepEqual(await run(["FRA"]), [{ uuid: "db0", colo: "FRA" }, []]);
  assert.deepEqual(await run(["OTP", "WAW", "CDG"]), [{ uuid: "db2", colo: "CDG" }, ["/d1/database/db0", "/d1/database/db1"]]);
  assert.deepEqual(await run(["OTP"], 4), [{ uuid: "db0", colo: "OTP" }, []]); // never deletes a database in use
  assert.deepEqual(await run(["OTP", "OTP", "OTP"]), [{ uuid: "db2", colo: "OTP" }, ["/d1/database/db0", "/d1/database/db1"]]);
});
