import { describe, expect, it } from "vitest";
import { forgetStatements, forgetTenantStatements, graphOf, link, nodeId } from "../../shared/graph";
import { createSession, deleteSession, ensureSchema, recordPull, recordRun } from "../src/store";
import { sqliteD1 } from "./sqlite-d1";

const SESSION = { kind: "build", title: "t", repo: "o/r", base_branch: "main", head_sha: "a".repeat(40), root: null, model: "m", created_by: "alice" };
async function setup() {
  const db = sqliteD1();
  await ensureSchema(db);
  return db;
}
const ok = { code: 0, timed_out: false, output: "SECRET-OUTPUT", files: [{ path: "src/a.ts", deleted: false, bytes: 9 }, { path: "old.ts", deleted: true, bytes: 0 }], skipped: [], seconds: 1.2 };

describe("context graph", () => {
  it("links a session to its repository, person, runs, files and pull request", async () => {
    const db = await setup();
    const s = await createSession(db, { ...SESSION, tenant_id: "acme" });
    await recordRun(db, s, "alice", "npm test", ok);
    await recordPull(db, s.id, 7, "https://github.com/o/r/pull/7");
    const g = await graphOf(db, "acme", s.id);
    const rels = g.edges.map((e) => e.rel).sort();
    expect(rels).toEqual(["changed", "deleted", "opened", "ran", "ran", "started", "works_on"]);
    expect([...new Set(g.nodes.map((n) => n.kind))].sort()).toEqual(["code_run", "code_session", "file", "person", "pull_request", "repo"]);
    const run = g.nodes.find((n) => n.kind === "code_run")!;
    expect(run.props).toMatchObject({ code: 0, timed_out: false, seconds: 1.2 });
  });

  it("keeps output and content out of the graph: only ids, paths, codes and sizes", async () => {
    const db = await setup();
    const s = await createSession(db, { ...SESSION, tenant_id: "acme" });
    await recordRun(db, s, "alice", "echo SECRET-OUTPUT", ok);
    const raw = JSON.stringify([db.raw.prepare("SELECT * FROM graph_nodes").all(), db.raw.prepare("SELECT * FROM graph_edges").all()]);
    expect(raw).not.toContain("SECRET-OUTPUT");
    expect(raw).not.toContain("npm test");
  });

  it("scopes everything to the workspace: two workspaces never share a node", async () => {
    const db = await setup();
    const a = await createSession(db, { ...SESSION, tenant_id: "acme" });
    const b = await createSession(db, { ...SESSION, tenant_id: "globex" });
    expect(nodeId("acme", { kind: "repo", ref: "o/r" })).not.toBe(nodeId("globex", { kind: "repo", ref: "o/r" }));
    // Each workspace sees only its own nodes, including the shared repository node.
    expect((await graphOf(db, "acme", b.id)).nodes).toEqual([]);
    expect((await graphOf(db, "globex", a.id)).nodes).toEqual([]);
    expect((await graphOf(db, "acme", a.id)).nodes.every((n) => n.id.includes(":acme:"))).toBe(true);
    expect((await graphOf(db, "globex", b.id)).nodes.every((n) => n.id.includes(":globex:"))).toBe(true);
  });

  it("erases a session's graph with the session, and leaves shared nodes that other sessions still use", async () => {
    const db = await setup();
    const one = await createSession(db, { ...SESSION, tenant_id: "acme" });
    const two = await createSession(db, { ...SESSION, tenant_id: "acme" });
    await recordRun(db, one, "alice", "a", ok);
    await recordRun(db, two, "alice", "b", ok);
    await deleteSession(db, "acme", one.id);
    expect((await graphOf(db, "acme", one.id)).edges).toEqual([]);
    // The other session is whole, and every edge it has still points at a node that exists.
    const left = await graphOf(db, "acme", two.id);
    expect(left.edges.length).toBeGreaterThan(0);
    const ids = new Set((db.raw.prepare("SELECT id FROM graph_nodes").all() as Array<{ id: string }>).map((n) => n.id));
    for (const e of db.raw.prepare("SELECT src, dst FROM graph_edges").all() as Array<{ src: string; dst: string }>) {
      expect(ids.has(e.src)).toBe(true);
      expect(ids.has(e.dst)).toBe(true);
    }
    expect(ids.has(nodeId("acme", { kind: "repo", ref: "o/r" }))).toBe(true);
  });

  it("erases a whole workspace", async () => {
    const db = await setup();
    const a = await createSession(db, { ...SESSION, tenant_id: "acme" });
    const b = await createSession(db, { ...SESSION, tenant_id: "globex" });
    await recordRun(db, a, "alice", "x", ok);
    await db.batch(forgetTenantStatements(db, "acme"));
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM graph_nodes WHERE tenant_id = 'acme'").get()).toEqual({ n: 0 });
    expect((await graphOf(db, "globex", b.id)).nodes.length).toBeGreaterThan(0);
  });

  it("keeps props short and is safe to record twice", async () => {
    const db = await setup();
    const edge = { from: { kind: "x", ref: "a", props: { long: "y".repeat(5000) } }, rel: "r", to: { kind: "x", ref: "b" } };
    await link(db, "acme", "s", [edge]);
    await link(db, "acme", "s", [edge]);
    const g = await graphOf(db, "acme", "s");
    expect(g.edges).toHaveLength(1);
    expect(String(g.nodes.find((n) => n.ref === "a")!.props.long)).toHaveLength(300);
    await db.batch(forgetStatements(db, "acme", "s"));
    expect((await graphOf(db, "acme", "s")).nodes).toEqual([]);
  });
});
