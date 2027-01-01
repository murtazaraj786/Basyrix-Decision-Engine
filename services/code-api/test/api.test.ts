import { generateKeyPairSync, verify } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import app from "../src/index";
import { appJwt } from "../src/github";
import { newSecrets, writeProblem } from "../src/guard";
import { authFor, githubGateway } from "../src/egress";
import { merge3 } from "../src/merge";
import { applyEdit, FOREIGN_MARKUP_PROBLEM, parseReply } from "../src/protocol";
import { renderHistory } from "../src/agent";
import type { Env } from "../src/env";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { sqliteD1 } from "./sqlite-d1";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const PEM = privateKey.export({ type: "pkcs1", format: "pem" }) as string;
const HOST = "https://code.basyrix.com";
const HEAD = "1".repeat(40);
const WORKFLOW = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n";
const PEOPLE: Record<string, { tenant_id: string; roles: string[] }> = {
  admin: { tenant_id: "basyrix", roles: ["admin"] },
  acme: { tenant_id: "acme", roles: ["enterprise_customer"] },
  globex: { tenant_id: "globex", roles: ["enterprise_customer"] },
  dev: { tenant_id: "acme", roles: ["code"] },
  approver: { tenant_id: "acme", roles: ["code_approver"] },
  viewer: { tenant_id: "acme", roles: ["demo"] },
  legacy: { tenant_id: "acme", roles: ["customer"] },
  phone: { tenant_id: "p", roles: ["shield_atlas"] },
};
type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any

let env: Env;
let replies: string[];
let prompts: J[];
let calls: Array<{ method: string; path: string; body: J; auth: string }>;
let files: Record<string, string>;
let pullFails: boolean;
let pullRefused: string;
let actionsAllowed: boolean;
let heads: Record<string, string>;
let tarHost = "https://codeload.github.com";
/** The same shape GitHub sends: everything under one top-level folder. */
function tarball(): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "repo-"));
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, "octo-app-1", p)), { recursive: true });
    writeFileSync(join(dir, "octo-app-1", p), c);
  }
  execFileSync("tar", ["-czf", join(dir, "a.tgz"), "-C", dir, "octo-app-1"]);
  return readFileSync(join(dir, "a.tgz"));
}
const b64 = (s: string) => Buffer.from(s).toString("base64");

beforeEach(() => {
  replies = [];
  prompts = [];
  calls = [];
  pullFails = false;
  pullRefused = "";
  actionsAllowed = true;
  heads = { main: HEAD, release: HEAD, "feature/x": "7".repeat(40) };
  files = { "src/app.js": "const a = 1;\nconst b = 2;\n", ".github/workflows/ci.yml": WORKFLOW, ".env": "KEY=1\n" };
  env = {
    CODE_DB: sqliteD1(),
    CODE_VAULT_KEY: "ab".repeat(32),
    AUTH_API: {
      async fetch(r: Request) {
        const who = /session=(\w+)/.exec(r.headers.get("cookie") ?? "")?.[1] ?? "";
        if (new URL(r.url).pathname === "/auth/settings") return Response.json({ settings: {} });
        return PEOPLE[who] ? Response.json({ ...PEOPLE[who], subject: who, kind: "session" }) : new Response("{}", { status: 401 });
      },
    },
    COUNCIL_API: {
      async fetch(r: Request) {
        const path = new URL(r.url).pathname;
        if (path === "/council/models") return Response.json({ workers_ai: [{ id: "@cf/x/coder", label: "Coder", note: "" }], default_members: [{ provider: "workers_ai", model: "@cf/x/coder" }], retired_workers_ai: [] });
        const b = await r.json();
        prompts.push(b);
        if (path === "/council/deliberate") return Response.json({ synthesis: { final_answer: "Looks fine." }, consensus_score: 0.8 });
        return Response.json({ text: replies.shift() ?? "<done>\nok\n</done>" });
      },
    },
  };
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    const u = new URL(url);
    const path = u.pathname + u.search;
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, path, body, auth: new Headers(init.headers).get("authorization") ?? "" });
    const ok = (v: unknown) => Response.json(v);
    if (path.startsWith("/app-manifests/")) return ok({ id: 77, slug: "basyrix-code-t", pem: PEM, html_url: "https://github.com/settings/apps/basyrix-code-t", owner: { login: "Octo" }, client_secret: "never-store-me" });
    if (path === "/app/installations") return ok([{ id: 5, account: { login: "someone-else" } }, { id: 9, account: { login: "octo" } }]);
    if (path === "/app/installations/9" && method === "DELETE") return new Response(null, { status: 204 });
    if (path === "/app") return ok({ slug: "basyrix-code-t", owner: { login: "Octo", type: "Organization" }, permissions: { contents: "write" } });
    if (path === "/app/installations/9/access_tokens" && body.permissions?.actions && !actionsAllowed) return new Response(JSON.stringify({ message: "The permissions requested are not granted to this installation." }), { status: 422 });
    if (path === "/app/installations/9/access_tokens") return ok({ token: "ghs_test" });
    if (path.startsWith("/installation/repositories")) return ok({ total_count: 1, repositories: [{ full_name: "octo/app", private: true, default_branch: "main", description: null, pushed_at: "2026" }] });
    if (path.includes("/tarball/")) return new Response(null, { status: 302, headers: { location: tarHost + "/x" } });
    if (u.hostname === "codeload.github.com") return new Response(tarball());
    if (path === "/repos/octo/app") return ok({ full_name: "octo/app", private: true, default_branch: "main" });
    if (path.startsWith("/repos/octo/app/branches?")) return ok([{ name: "main", protected: false }, { name: "release", protected: true }, { name: "feature/x", protected: false }]);
    if (path.startsWith("/repos/octo/app/branches/")) {
      const name = decodeURIComponent(path.slice(25));
      return heads[name] ? ok({ commit: { sha: heads[name] }, protected: name === "release" }) : new Response("{}", { status: 404 });
    }
    if (method === "POST" && path.endsWith("/git/refs")) heads[body.ref.slice(11)] = body.sha;
    if (method === "PATCH" && path.includes("/git/refs/heads/")) heads[path.split("/git/refs/heads/")[1]] = body.sha;
    if (path.startsWith("/repos/octo/app/pulls?")) return ok(path.includes("feature%2Fx") ? [{ number: 5, html_url: "https://github.com/octo/app/pull/5" }] : []);
    if (path.startsWith("/repos/octo/app/actions/runs?")) return ok({ workflow_runs: [{ id: 1, name: "CI", display_title: "t", event: "push", status: "completed", conclusion: "failure", head_branch: "b", head_sha: HEAD, html_url: "u", created_at: "2026" }] });
    if (path.startsWith("/repos/octo/app/actions/runs/1/jobs")) return ok({ jobs: [{ id: 8, name: "lint", status: "completed", conclusion: "success", steps: [] }, { id: 7, name: "unit", status: "completed", conclusion: "failure", steps: [{ name: "npm test", conclusion: "failure" }] }] });
    if (path === "/repos/octo/app/actions/jobs/7/logs") return new Response(null, { status: 302, headers: { location: "https://logs1.blob.core.windows.net/log" } });
    if (u.hostname === "logs1.blob.core.windows.net") return new Response(`2026-12-26T05:00:00.1Z key AKIA${"B".repeat(16)}\n2026-12-26T05:00:00.1Z \u001b[31mExpected 2, got 1\u001b[0m\n2026-12-26T05:00:00.2Z ##[error]Process completed with exit code 1.\n`);
    if (path === "/repos/octo/app/actions/runs/1") return ok({ id: 1, name: "CI", event: "push", status: "completed", conclusion: "failure", head_branch: "feature/x", head_sha: HEAD, created_at: "2026" });
    if (path === "/repos/octo/app/actions/runs/2") return ok({ id: 2, head_branch: "main" });
    if (path.startsWith("/repos/octo/app/actions/")) return new Response(null, { status: 204 });
    if (path.includes("/git/trees/")) return ok({ truncated: false, tree: [...Object.keys(files).map((p) => ({ path: p, mode: "100644", type: "blob", sha: b64(p).replace(/[+/=]/g, "_"), size: files[p].length })), { path: "link", mode: "120000", type: "blob", sha: "l" }] });
    if (path.includes("/git/blobs/")) return ok({ content: b64(files[Object.keys(files).find((p) => path.endsWith(b64(p).replace(/[+/=]/g, "_")))!]) });
    if (path === "/repos/actions/checkout/commits/v4") return ok({ sha: "c".repeat(40) });
    if (path.includes("/git/commits/")) return ok({ tree: { sha: "t0" } });
    if (path.endsWith("/git/trees")) return ok({ sha: "t1" });
    if (path.endsWith("/git/commits")) return ok({ sha: "2".repeat(40) });
    if (path.includes("/git/refs")) return ok({});
    if (path.endsWith("/pulls") && pullRefused && (pullRefused !== "Draft pull requests are not supported in this repository." || body.draft)) return new Response(JSON.stringify({ message: "Validation Failed", errors: [{ resource: "PullRequest", code: "custom", message: pullRefused }] }), { status: 422 });
    if (path.endsWith("/pulls")) return pullFails ? new Response("{}", { status: 500 }) : ok({ number: 12, html_url: "https://github.com/octo/app/pull/12" });
    if (path.endsWith("/pulls/12")) return ok({ number: 12, html_url: "u", state: "open", merged: false, draft: true });
    if (path.includes("/check-runs")) return ok({ check_runs: [{ name: "test", status: "completed", conclusion: "success", html_url: "u" }] });
    return new Response(JSON.stringify({ message: "Not Found" }), { status: 404 });
  });
});
afterEach(() => vi.unstubAllGlobals());

async function call(who: string | null, method: string, path: string, body?: unknown, origin = HOST): Promise<{ status: number; json: J; headers: Headers }> {
  const headers: Record<string, string> = { origin };
  if (who) headers.cookie = `session=${who}`;
  const r = await app.request(HOST + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }, env);
  const t = await r.text();
  let json: J = t;
  try { json = JSON.parse(t); } catch { /* stream or redirect */ }
  return { status: r.status, json, headers: r.headers };
}
async function connect(who = "admin", mode = "write") {
  const start = await call(who, "POST", "/code/github/connect", { mode });
  const state = new URL(start.json.action).searchParams.get("state")!;
  return { start, state, back: await call(who, "GET", `/code/github/callback?code=abcdefgh123&state=${state}`) };
}
async function session(extra: object = {}) {
  await connect();
  return (await call("admin", "POST", "/code/sessions", { repo: "octo/app", title: "Change A", ...extra })).json;
}
const say = async (id: string, message = "do it") => {
  const r = await call("admin", "POST", `/code/sessions/${id}/messages`, { message });
  return String(typeof r.json === "string" ? r.json : JSON.stringify(r.json)).trim().split("\n").map((l) => JSON.parse(l)) as J[];
};
const EDIT = '<edit path="src/app.js">\n<find>\nconst a = 1;\n</find>\n<replace>\nconst a = "$&";\n</replace>\n</edit>\n<done>\nChanged a.\n</done>';

const DISPATCH = `name: "Deploy app"\non:\n  workflow_dispatch:\n    inputs:\n      target:\n        description: Where to\n        type: choice\n        required: true\n        options:\n          - staging\n          - production\n      dry:\n        type: boolean\n        default: true # safe\npermissions:\n  contents: read\njobs: {}\n`;

describe("access", () => {
  it("needs a session, the right role and the same origin", async () => {
    expect((await call(null, "GET", "/code/me")).status).toBe(401);
    expect((await call("phone", "GET", "/code/me")).status).toBe(403);
    expect((await call("acme", "GET", "/code/me")).json).toEqual({ builder: false, can: { write: true, approve: true }, github: { status: "none" } });
    expect((await call("acme", "POST", "/code/github/connect", {}, "https://sandbox.basyrix.com")).status).toBe(403);
  });
  it("separates viewing, working and approving", async () => {
    expect((await call("legacy", "GET", "/code/me")).status).toBe(403);
    await connect("dev");
    expect((await call("viewer", "GET", "/code/pipelines")).status).toBe(200);
    for (const who of ["viewer", "approver"]) expect((await call(who, "POST", "/code/pipelines/scan", { repo: "octo/app" })).status, who).toBe(403);
    expect((await call("viewer", "GET", "/code/github/callback?code=abcdefgh123&state=x")).status).toBe(403);
    const scan = (await call("dev", "POST", "/code/pipelines/scan", { repo: "octo/app" })).json;
    const { id } = (await call("dev", "POST", `/code/pipelines/scans/${scan.id}/fix`, {})).json;
    const s = (await call("approver", "GET", `/code/sessions/${id}`)).json;
    expect((await call("viewer", "POST", `/code/sessions/${id}/ship`, { revision: s.revision })).status).toBe(403);
    expect((await call("approver", "POST", `/code/sessions/${id}/ship`, { revision: s.revision })).status).toBe(200);
  });
  it("keeps customers out of the builder", async () => {
    await connect("acme");
    expect((await call("acme", "POST", "/code/sessions", { repo: "octo/app", title: "x" })).status).toBe(403);
    expect((await call("acme", "GET", "/code/models")).status).toBe(403);
  });
});

describe("GitHub connector", () => {
  it("signs an RS256 token GitHub can verify from a PKCS#1 key", async () => {
    const [h, p, s] = (await appJwt(77, PEM)).split(".");
    expect(verify("RSA-SHA256", Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, "base64url"))).toBe(true);
    expect(JSON.parse(Buffer.from(p, "base64url").toString())).toMatchObject({ iss: "77" });
  });
  it("asks for read-only access by default and stores only an encrypted key", async () => {
    const { start, back } = await connect("acme", "read");
    expect(start.json.manifest.default_permissions).toEqual({ metadata: "read", contents: "read" });
    expect(start.json.manifest.public).toBe(false);
    expect(back.status).toBe(302);
    const row = JSON.stringify((env.CODE_DB as J).raw.prepare("SELECT * FROM cd_github").all());
    expect(row).not.toContain("PRIVATE KEY");
    expect(row).not.toContain("never-store-me");
    const me = await call("acme", "GET", "/code/me");
    expect(me.json.github).toMatchObject({ status: "connected", owner: "Octo", mode: "read" });
    expect(JSON.stringify(me.json)).not.toContain("envelope");
  });
  it("uses a state once, and only for the person who started", async () => {
    const start = await call("acme", "POST", "/code/github/connect", {});
    const state = new URL(start.json.action).searchParams.get("state")!;
    expect((await call("globex", "GET", `/code/github/callback?code=abcdefgh123&state=${state}`)).headers.get("location")).toContain("github=expired");
    expect((await call("acme", "GET", `/code/github/callback?code=abcdefgh123&state=${state}`)).headers.get("location")).toContain("github.com/apps/");
    expect((await call("acme", "GET", `/code/github/callback?code=abcdefgh123&state=${state}`)).headers.get("location")).toContain("github=expired");
  });
  it("cannot be read from another workspace, and a copied key does not open", async () => {
    await connect("acme");
    expect((await call("globex", "GET", "/code/repos")).status).toBe(409);
    (env.CODE_DB as J).raw.exec("INSERT INTO cd_github SELECT 'globex', app_id, slug, app_url, owner, installation_id, envelope, mode, connected_by, created_at FROM cd_github");
    expect((await call("globex", "GET", "/code/repos")).status).toBe(503);
  });
  it("uninstalls from GitHub on disconnect, and says so when the vault key is missing", async () => {
    await connect("acme");
    expect((await call("acme", "DELETE", "/code/github")).json).toMatchObject({ disconnected: true, uninstalled: true });
    delete env.CODE_VAULT_KEY;
    expect((await call("acme", "POST", "/code/github/connect", {})).status).toBe(503);
  });
});

describe("pipelines", () => {
  it("scans with a token limited to one repository, and keeps results in the workspace", async () => {
    await connect("acme", "read");
    const s = await call("acme", "POST", "/code/pipelines/scan", { repo: "octo/app" });
    expect(s.json).toMatchObject({ status: "fail", workflows: 1, sha: HEAD });
    expect(s.json.findings.map((f: J) => f.rule)).toEqual(expect.arrayContaining(["unprotected-branch", "unpinned-action", "missing-permissions"]));
    expect(calls.filter((c) => c.path.endsWith("access_tokens")).at(-1)!.body).toEqual({ permissions: { metadata: "read", contents: "read" }, repositories: ["app"] });
    expect((await call("acme", "GET", "/code/pipelines")).json).toHaveLength(1);
    expect((await call("globex", "GET", "/code/pipelines")).json).toEqual([]);
    expect((await call("globex", "GET", `/code/pipelines/scans/${s.json.id}`)).status).toBe(404);
    expect((await call("acme", "POST", `/code/pipelines/scans/${s.json.id}/fix`, {})).status).toBe(409);
  });
  it("prepares a fix a customer can approve, and only then writes to GitHub", async () => {
    await connect("acme");
    const scan = (await call("acme", "POST", "/code/pipelines/scan", { repo: "octo/app" })).json;
    const { id } = (await call("acme", "POST", `/code/pipelines/scans/${scan.id}/fix`, {})).json;
    const s = (await call("acme", "GET", `/code/sessions/${id}`)).json;
    expect(s.files[0].content).toContain(`actions/checkout@${"c".repeat(40)} # v4`);
    expect(calls.some((c) => c.path.includes("/git/refs"))).toBe(false);
    expect((await call("globex", "POST", `/code/sessions/${id}/ship`, { revision: s.revision })).status).toBe(404);
    const shipped = await call("acme", "POST", `/code/sessions/${id}/ship`, { revision: s.revision });
    expect(shipped.json.session).toMatchObject({ pr_number: 12, files: [] });
    expect(calls.filter((c) => c.path.endsWith("access_tokens")).at(-1)!.body.permissions.workflows).toBe("write");
  });
  it("rejects repository names that would change the API path", async () => {
    await connect("acme");
    for (const repo of ["octo/..", "octo/app/../../x", "octo", "a b/c"]) expect((await call("acme", "POST", "/code/pipelines/scan", { repo })).status).toBe(422);
  });
});

describe("questions and conversation memory", () => {
  it("lets the model ask a question with answers, keeps the draft, and ends the turn", async () => {
    const s = await session();
    replies = [EDIT.replace(/<done>[\s\S]*<\/done>/, "") + '<ask>\nKeep `b` or drop it?\n- Keep it\n- Drop it\n- Keep it\n</ask>'];
    const done = (await say(s.id)).at(-1);
    expect(done.type).toBe("done");
    const last = done.session.messages.at(-1);
    expect(last.content).toBe("Keep `b` or drop it?");
    expect(last.steps.find((x: J) => x.kind === "ask")).toMatchObject({ ok: true, choices: ["Keep it", "Drop it"] });
    expect(done.session.files.map((f: J) => f.path)).toEqual(["src/app.js"]);
    expect(prompts).toHaveLength(1);
  });
  it("shows the model its own question, the answers it offered, and the reply, on the next turn", async () => {
    const s = await session();
    replies = ["<ask>\nWhich database?\n- SQLite\n- Postgres\n</ask>"];
    await say(s.id);
    replies = ["<done>\nUsing Postgres.\n</done>"];
    await say(s.id, "Postgres");
    const text = prompts.at(-1)!.prompt;
    expect(text).toContain("You: Which database?");
    expect(text).toContain("(answers you offered: SQLite | Postgres)");
    expect(text).toContain("The person now asks:\nPostgres");
  });
  it("ends a turn on a question even if the model also says it is done", async () => {
    const s = await session();
    replies = ["<ask>\nAnything else?\n</ask>\n<done>\nAll done.\n</done>"];
    const last = (await say(s.id)).at(-1).session.messages.at(-1);
    expect(last.content).toBe("Anything else?");
  });
  it("reads an ask block whole or not at all, and keeps answers short and few", () => {
    expect(parseReply("<ask>\nWhich?\n- a\n- b\n- a\n</ask>").actions).toEqual([{ kind: "ask", question: "Which?", choices: ["a", "b"] }]);
    expect(parseReply("<ask>\nWhich?\n- a").actions).toEqual([]);
    expect(parseReply("<ask>\nWhich?").problems).toHaveLength(1);
    expect(parseReply("<ask>\n- only an answer\n</ask>")).toMatchObject({ actions: [], problems: [expect.stringContaining("no question")] });
    const many = parseReply(`<ask>\nQ?\n${Array.from({ length: 9 }, (_, i) => `- option ${i}`).join("\n")}\n- ${"x".repeat(300)}\n</ask>`).actions[0] as J;
    expect(many.choices).toHaveLength(6);
    expect(parseReply(`<ask>\nQ?\n- ${"x".repeat(300)}\n</ask>`).actions[0]).toMatchObject({ choices: ["x".repeat(120)] });
  });
  const msg = (role: "user" | "assistant", content: string, steps: J[] = []) => ({ role, content, steps, created_at: "" }) as never;
  it("remembers the last twenty messages, and the end of a long one where its question is", () => {
    const many = Array.from({ length: 30 }, (_, i) => msg(i % 2 ? "assistant" : "user", `message ${i}`));
    const text = renderHistory(many);
    expect(text).toContain("message 10");
    expect(text).toContain("message 29");
    expect(text).not.toContain("message 9\n");
    const long = renderHistory([msg("assistant", "START " + "x".repeat(20_000) + " END: which one do you want?")]);
    expect(long).toContain("START");
    expect(long).toContain("END: which one do you want?");
    expect(long).toContain("left out");
    expect(long.length).toBeLessThan(7000);
  });
  it("carries what earlier commands ran, even though their output is not kept", () => {
    const text = renderHistory([msg("assistant", "Ran the tests.", [{ kind: "run", text: "npm test (exit 1)", ok: false, output: "secret-looking output" }, { kind: "edit", text: "src/a.ts", ok: true }])]);
    expect(text).toContain("npm test (exit 1) (failed)");
    expect(text).not.toContain("secret-looking output");
    expect(text).not.toContain("src/a.ts");
  });
  it("drops the oldest messages first when the history outgrows its budget", () => {
    const text = renderHistory(Array.from({ length: 20 }, (_, i) => msg("user", `#${i} ` + "y".repeat(5900))));
    expect(text.length).toBeLessThan(62_000);
    expect(text).toContain("#19 ");
    expect(text).not.toContain("#0 ");
  });
});

describe("a model that uses its own tool-call format", () => {
  const DSML = '<｜DSML｜ calls>\n<｜DSML｜ invoke name="code">\nconst a = await Promise.all([repo.read("src/a.js")]);\nreturn a;\n</｜DSML｜ parameter>\n</｜DSML｜ invoke>\n</｜DSML｜ calls>';
  it("flags foreign markup instead of treating it as a plain answer", () => {
    expect(parseReply(DSML).problems).toEqual([FOREIGN_MARKUP_PROBLEM]);
    expect(parseReply("<function_calls>\n<invoke name=\"read\">\n</invoke>\n</function_calls>").problems).toEqual([FOREIGN_MARKUP_PROBLEM]);
    expect(parseReply("<|tool_call_begin|>read<|tool_call_end|>").problems).toEqual([FOREIGN_MARKUP_PROBLEM]);
  });
  it("leaves ordinary answers and markup inside a file alone", () => {
    expect(parseReply("The function_calls table has two rows.").problems).toEqual([]);
    expect(parseReply("Use a <div> and a <b>tag</b> here.").problems).toEqual([]);
    expect(parseReply('<write path="a.html">\n<invoke name="x"></invoke>\n</write>').problems).toEqual([]);
  });
  it("tells the model, lets it recover, and reads the files it asks for next", async () => {
    const s = await session();
    replies = [DSML, '<read path="src/app.js"/>', "<done>\nRead it.\n</done>"];
    const done = (await say(s.id)).at(-1);
    expect(done.type).toBe("done");
    expect(prompts[1].prompt).toContain("Problem: Your reply used a tool-call format that is not ours");
    expect(done.session.messages.at(-1).content).toBe("Read it.");
  });
  it("stops with a clear error, not raw markup, if it keeps doing it", async () => {
    const s = await session();
    replies = [DSML, DSML, DSML];
    const events = await say(s.id);
    expect(events.at(-1)).toMatchObject({ type: "error", detail: expect.stringContaining("own tool-call format") });
    expect(JSON.stringify(events)).not.toContain("DSML");
  });
});

describe("builder", () => {
  it("reads, edits into a draft and never touches GitHub", async () => {
    const s = await session();
    replies = ['<read path="src/app.js"/>', EDIT];
    const events = await say(s.id);
    const done = events.at(-1);
    expect(done.type).toBe("done");
    expect(done.session.files).toEqual([{ path: "src/app.js", content: 'const a = "$&";\nconst b = 2;\n', original: files["src/app.js"], mode: "100644" }]);
    expect(prompts[1].prompt).toContain("const b = 2;");
    // Without the Worker Loader binding, scripts are neither offered nor run.
    expect(prompts[0].system).not.toContain("<code>");
    expect(calls.some((c) => c.method !== "GET" && c.path.startsWith("/repos/"))).toBe(false);
  });
  it("keeps credentials out and an app in its folder, and lets pipelines into the draft", async () => {
    actionsAllowed = false;
    const s = await session({ kind: "app", root: "apps/x" });
    replies = ['<write path=".github/workflows/x.yml">\na\n</write>\n<read path=".env"/>\n<write path=".env">\nK=1\n</write>\n<write path="src/app.js">\na\n</write>\n<write path="apps/x/index.html">\n<p>hi</p>\n</write>\n<done>\nx\n</done>'];
    const done = (await say(s.id)).at(-1);
    expect(done.session.files.map((f: J) => f.path)).toEqual([".github/workflows/x.yml", "apps/x/index.html"]);
    expect(prompts.map((p) => p.prompt).join()).not.toContain("KEY=1");
    expect(prompts[0].system).toContain("You cannot see or manage CI");
    expect((await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: done.session.revision, pull: false })).status).toBe(200);
  });
  it("checks, repairs and runs CI from the chat", async () => {
    files[".github/workflows/deploy.yml"] = DISPATCH;
    const s = await session({ branch: "feature/x", direct: true });
    replies = [
      "<ci/>",
      '<ci-log run="1"/>',
      EDIT.replace("<done>", '<ci-rerun run="1"/>\n<ci-run workflow=".github/workflows/deploy.yml">\ntarget=staging\ndry=false\n</ci-run>\n<ci-wait run="1"/>\n<done>'),
    ];
    const done = (await say(s.id, "fix ci")).at(-1).session;
    expect(prompts[0].system).toContain("GitHub Actions on the branch feature/x");
    expect(prompts[1].prompt).toContain("run 1: CI, completed (failure)");
    expect(prompts[1].prompt).toContain(".github/workflows/deploy.yml (Deploy app): target required");
    expect(prompts[2].prompt).toContain('unit: failure, failed at "npm test"');
    expect(prompts[2].prompt).toContain("Expected 2, got 1");
    expect(prompts[2].prompt).toContain("[AWS access key removed]");
    expect(prompts[2].prompt).not.toContain("AKIA" + "B".repeat(16));
    expect(calls.find((c) => c.path === "/log")!.auth).toBe("");
    expect(done.files.map((f: J) => f.path)).toEqual(["src/app.js"]);
    expect(calls.some((c) => c.path.endsWith("/runs/1/rerun-failed-jobs"))).toBe(true);
    expect(calls.find((c) => c.path.endsWith("/deploy.yml/dispatches"))!.body).toEqual({ ref: "feature/x", inputs: { target: "staging", dry: "false" } });
    const audit = (await call("admin", "GET", "/code/audit")).json;
    expect(audit.filter((e: J) => e.event.startsWith("ci.")).map((e: J) => e.event).sort()).toEqual(["ci.rerun", "ci.started"]);
    replies = ['<ci-cancel run="2"/>', "<done>\nno\n</done>"];
    await say(s.id);
    expect(calls.some((c) => c.path.endsWith("/runs/2/cancel"))).toBe(true);
  });
  it("sends exactly the revision that was approved", async () => {
    const s = await session();
    replies = [EDIT];
    const d = (await say(s.id)).at(-1).session;
    expect((await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision - 1 })).status).toBe(409);
    const r = await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision, title: "Fix @someone", body: "x" });
    expect(r.status).toBe(200);
    const ref = calls.find((c) => c.path.endsWith("/git/refs"))!;
    expect(ref.body.ref).toMatch(/^refs\/heads\/basyrix\/change-a-[0-9a-f]{8}$/);
    const pr = calls.find((c) => c.path.endsWith("/pulls"))!;
    expect(pr.body).toMatchObject({ base: "main", draft: true });
    expect(pr.body.title).not.toContain("@someone");
    replies = ['<write path="src/new.js">\nx\n</write>\n<done>\nmore\n</done>'];
    const d2 = (await say(s.id)).at(-1).session;
    await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d2.revision });
    expect(calls.find((c) => c.method === "PATCH")!.body.force).toBe(false);
    expect(calls.filter((c) => c.path.endsWith("/pulls"))).toHaveLength(1);
  });
  it("retries a failed pull request without committing twice", async () => {
    const s = await session();
    replies = [EDIT];
    const d = (await say(s.id)).at(-1).session;
    pullFails = true;
    expect((await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision })).status).toBe(502);
    pullFails = false;
    const now = (await call("admin", "GET", `/code/sessions/${s.id}`)).json;
    expect(now).toMatchObject({ pr_number: null, files: [] });
    expect((await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: now.revision })).status).toBe(200);
    expect(calls.filter((c) => c.path.endsWith("/git/commits"))).toHaveLength(1);
  });
  it("says the commit stands when GitHub cannot open a pull request, and why", async () => {
    const make = async () => {
      const s = await session();
      replies = [EDIT];
      const d = (await say(s.id)).at(-1).session;
      return { s, r: await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision }) };
    };
    pullRefused = "The main branch has no history in common with basyrix/x";
    const a = await make();
    expect(a.r.status).toBe(409);
    expect(a.r.json.detail).toMatch(/^Your changes are committed to basyrix\/.*shares no history with main/);
    expect((await call("admin", "GET", `/code/sessions/${a.s.id}`)).json).toMatchObject({ files: [], pr_number: null });
    pullRefused = "Something else";
    expect((await make()).r.json.detail).toContain("GitHub said: Something else");
    // The draft refusal is also only in the details, so the fallback to a normal pull request depends on reading them.
    pullRefused = "Draft pull requests are not supported in this repository.";
    expect((await make()).r.status).toBe(200);
    expect(calls.filter((c) => c.path.endsWith("/pulls")).at(-1)!.body.draft).toBe(false);
  });
  it("blocks a new secret at the gate without repeating it", async () => {
    const s = await session();
    const secret = "AKIA" + "A".repeat(16);
    const d = (await call("admin", "PUT", `/code/sessions/${s.id}/file`, { path: "src/k.js", content: `x\nconst k="${secret}"` })).json;
    const r = await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision });
    expect(r.status).toBe(422);
    expect(r.json.detail).toContain("line 2");
    expect(r.json.detail).not.toContain(secret);
  });
  it("runs one request at a time and frees the session after an error", async () => {
    const s = await session();
    (env.CODE_DB as J).raw.exec(`UPDATE cd_sessions SET lock_ms = ${Date.now() + 60000}`);
    expect((await call("admin", "POST", `/code/sessions/${s.id}/messages`, { message: "x" })).status).toBe(409);
    (env.CODE_DB as J).raw.exec("UPDATE cd_sessions SET lock_ms = 0");
    replies = [""];
    expect((await say(s.id)).at(-1).type).toBe("error");
    expect((await call("admin", "GET", `/code/sessions/${s.id}`)).json.busy).toBe(false);
  });
  it("asks Council for a second opinion", async () => {
    const s = await session();
    replies = [EDIT];
    await say(s.id);
    const r = await call("admin", "POST", `/code/sessions/${s.id}/review`, {});
    expect(r.json.messages.at(-1).content).toContain("agreement 80%");
  });
});

describe("branches and CI", () => {
  const edited = async (s: J) => { replies = [EDIT]; return (await say(s.id)).at(-1).session; };
  const ship = (s: J, extra: object = {}) => call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: s.revision, ...extra });

  it("lists branches and starts from the chosen one", async () => {
    const s = await session({ branch: "feature/x" });
    expect(s).toMatchObject({ base_branch: "feature/x", head_sha: "7".repeat(40), branch: null });
    expect((await call("admin", "GET", "/code/branches?repo=octo/app")).json).toMatchObject({ default: "main", branches: [{ name: "main" }, { name: "release" }, { name: "feature/x" }] });
  });
  it("commits without a pull request, then opens one later", async () => {
    const r = await ship(await edited(await session()), { pull: false, branch: "feature/risk", title: "T", message: "Add risk" });
    expect(r.json.session).toMatchObject({ branch: "feature/risk", pr_number: null, files: [] });
    expect(calls.find((c) => c.path.endsWith("/git/commits"))!.body.message).toBe("Add risk");
    expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/pulls"))).toBe(false);
    expect((await ship(r.json.session, { pull: false })).status).toBe(422);
    expect((await ship(r.json.session)).json.session.pr_number).toBe(12);
    expect(calls.filter((c) => c.path.endsWith("/git/commits"))).toHaveLength(1);
  });
  it("can keep committing to an existing branch and picks up its pull request", async () => {
    const s = await edited(await session({ branch: "feature/x", direct: true }));
    expect((await ship(s)).json.session).toMatchObject({ branch: "feature/x", base_branch: "main", pr_number: 5 });
    expect(calls.find((c) => c.method === "PATCH")).toMatchObject({ path: "/repos/octo/app/git/refs/heads/feature/x", body: { force: false } });
  });
  it("never commits to the default or a protected branch, or over an existing one", async () => {
    await connect();
    for (const branch of ["main", "release"]) expect((await call("admin", "POST", "/code/sessions", { repo: "octo/app", title: "x", branch, direct: true })).status, branch).toBe(422);
    const s = await edited(await session());
    for (const [branch, status] of [["main", 422], ["feature/x", 409], ["a..b", 422], ["-x", 422], ["a b", 422], ["x.lock", 422], ["x/", 422]] as const) expect((await ship(s, { branch })).status, branch).toBe(status);
    expect(calls.some((c) => c.path.includes("/git/refs"))).toBe(false);
  });
  it("shows runs, and starts only declared workflows with valid inputs on the session's branch", async () => {
    files[".github/workflows/deploy.yml"] = DISPATCH;
    const s = (await ship(await edited(await session()), { pull: false })).json.session;
    const ci = (await call("admin", "GET", `/code/sessions/${s.id}/ci`)).json;
    expect(ci).toMatchObject({ state: "ready", runs: [{ id: 1, conclusion: "failure" }] });
    expect(ci.workflows).toEqual([{ path: ".github/workflows/deploy.yml", name: "Deploy app", inputs: [
      { name: "target", description: "Where to", required: true, type: "choice", default: "", options: ["staging", "production"] },
      { name: "dry", description: "", required: false, type: "boolean", default: "true", options: [] }] }]);
    const run = (body: object, who = "admin") => call(who, "POST", `/code/sessions/${s.id}/ci/run`, body);
    expect((await run({ workflow: ".github/workflows/ci.yml" })).status).toBe(422);
    expect((await run({ workflow: ".github/workflows/deploy.yml" })).json.detail).toContain("target is required");
    expect((await run({ workflow: ".github/workflows/deploy.yml", inputs: { target: "moon" } })).status).toBe(422);
    expect((await run({ workflow: ".github/workflows/deploy.yml", inputs: { target: "staging", extra: "x" } })).status).toBe(200);
    expect(calls.find((c) => c.path.endsWith("/dispatches"))).toMatchObject({ path: "/repos/octo/app/actions/workflows/deploy.yml/dispatches", body: { ref: s.branch, inputs: { target: "staging", dry: "true" } } });
    expect((await run({ workflow: ".github/workflows/deploy.yml" }, "viewer")).status).toBe(403);
  });
  it("scans, fixes and runs CI on any branch", async () => {
    await connect("acme");
    const scan = async (branch?: string) => (await call("acme", "POST", "/code/pipelines/scan", { repo: "octo/app", branch })).json;
    const main = await scan();
    const x = await scan("feature/x");
    expect(main.findings.map((f: J) => f.rule)).toContain("unprotected-branch");
    expect(x).toMatchObject({ branch: "feature/x", sha: "7".repeat(40), is_default: false, direct_ok: true });
    expect(x.findings.map((f: J) => f.rule)).not.toContain("unprotected-branch");
    expect((await call("acme", "GET", "/code/pipelines")).json.map((s: J) => s.branch).sort()).toEqual(["feature/x", "main"]);
    expect((await call("acme", "POST", "/code/pipelines/scan", { repo: "octo/app", branch: "gone" })).status).toBe(404);
    const get = async (id: string) => (await call("acme", "GET", `/code/sessions/${id}`)).json;
    expect(await get((await call("acme", "POST", `/code/pipelines/scans/${x.id}/fix`, {})).json.id)).toMatchObject({ base_branch: "feature/x", branch: null });
    expect(await get((await call("acme", "POST", `/code/pipelines/scans/${x.id}/fix`, { direct: true })).json.id)).toMatchObject({ base_branch: "main", branch: "feature/x" });
    expect((await call("acme", "POST", `/code/pipelines/scans/${main.id}/fix`, { direct: true })).status).toBe(422);
    files[".github/workflows/deploy.yml"] = DISPATCH;
    expect((await call("acme", "GET", "/code/ci?repo=octo/app&branch=main")).json).toMatchObject({ state: "ready", checks: [{ name: "test" }], workflows: [{ name: "Deploy app" }] });
    const run = (who: string) => call(who, "POST", "/code/ci/run", { repo: "octo/app", branch: "main", workflow: ".github/workflows/deploy.yml", inputs: { target: "staging" } });
    expect((await run("viewer")).status).toBe(403);
    expect((await run("acme")).status).toBe(200);
    expect(calls.at(-1)!.body.ref).toBe("main");
    expect((await call("acme", "POST", "/code/ci/runs/2/cancel", { repo: "octo/app", branch: "feature/x" })).status).toBe(404);
    expect((await call("globex", "GET", "/code/ci?repo=octo/app&branch=main")).status).toBe(409);
  });
  it("brings newer pushes under a draft, and refuses to overwrite or guess", async () => {
    files["src/app.js"] = "a\nb\nc\nd\ne\n";
    const s = await session({ branch: "feature/x", direct: true });
    const put = async (content: string) => (await call("admin", "PUT", `/code/sessions/${s.id}/file`, { path: "src/app.js", content })).json;
    const sync = () => call("admin", "POST", `/code/sessions/${s.id}/sync`, {});
    let d = await put("a\nb\nc\nd\nMINE\n");
    expect((await sync()).json.updated).toBe(false);
    heads["feature/x"] = "8".repeat(40);
    files["src/app.js"] = "THEIRS\nb\nc\nd\ne\n";
    expect((await call("admin", "GET", `/code/sessions/${s.id}/upstream`)).json).toEqual({ branch: "feature/x", behind: true });
    expect((await ship(d)).json.detail).toContain("newer commits");
    const r = (await sync()).json;
    expect(r.session).toMatchObject({ head_sha: "8".repeat(40), files: [{ original: files["src/app.js"], content: "THEIRS\nb\nc\nd\nMINE\n" }] });
    expect(r.session.revision).toBeGreaterThan(d.revision);
    heads["feature/x"] = "9".repeat(40);
    files["src/app.js"] = "THEIRS\nb\nc\nd\nOTHER\n";
    const clash = await sync();
    expect(clash.status).toBe(409);
    expect(clash.json.detail).toContain("src/app.js");
    d = (await call("admin", "GET", `/code/sessions/${s.id}`)).json;
    expect(d).toMatchObject({ head_sha: "8".repeat(40), busy: false });
    d = (await call("admin", "POST", `/code/sessions/${s.id}/discard`, { path: "src/app.js" })).json;
    expect((await sync()).json.session).toMatchObject({ head_sha: "9".repeat(40), files: [] });
  });
  it("re-runs and cancels only runs on its own branch", async () => {
    const s = (await ship(await edited(await session({ branch: "feature/x", direct: true })))).json.session;
    const act = (run: number, action: string) => call("admin", "POST", `/code/sessions/${s.id}/ci/runs/${run}/${action}`, {});
    expect((await act(1, "rerun-failed")).status).toBe(200);
    expect(calls.at(-1)!.path).toBe("/repos/octo/app/actions/runs/1/rerun-failed-jobs");
    for (const [run, action] of [[2, "cancel"], [1, "delete"], [1, "constructor"]] as const) expect((await act(run, action)).status, action).toBe(404);
  });
  it("explains how to allow CI on an older connection", async () => {
    actionsAllowed = false;
    const s = (await ship(await edited(await session()))).json.session;
    expect((await call("admin", "GET", `/code/sessions/${s.id}/ci`)).json).toMatchObject({ state: "not-allowed", reason: "permission", settings_url: "https://github.com/organizations/Octo/settings/apps/basyrix-code-t/permissions" });
    expect((await call("admin", "POST", `/code/sessions/${s.id}/ci/run`, { workflow: "x" })).status).toBe(409);
  });
});

describe("session container", () => {
  // The real runner from the image, as a local process; only the network around it is missing.
  let proc: ChildProcess;
  const port = 18000 + Math.floor(Math.random() * 2000);
  const realFetch = globalThis.fetch;
  let destroyed: string[];
  beforeEach(async () => {
    const dir = mkdtempSync(join(tmpdir(), "sbx-"));
    mkdirSync(join(dir, "work"));
    mkdirSync(join(dir, "base"));
    destroyed = [];
    proc = spawn(process.execPath, ["sandbox/runner.mjs"], { env: { PATH: process.env.PATH, HOME: dir, PORT: String(port), SANDBOX_HOST: "127.0.0.1", SANDBOX_WORK: join(dir, "work"), SANDBOX_BASE: join(dir, "base") }, stdio: "inherit" });
    env.SANDBOX = { getByName: (name) => ({ fetch: (r) => realFetch(new Request(r.url.replace("http://sandbox", `http://127.0.0.1:${port}`), r)), destroy: async () => void destroyed.push(name) }) };
    for (let i = 0; i < 100; i++) if (await realFetch(`http://127.0.0.1:${port}/state`).then(() => true, () => false)) break; else await new Promise((r) => setTimeout(r, 30));
  });
  afterEach(() => { proc.kill("SIGKILL"); tarHost = "https://codeload.github.com"; });
  const ran = (s: J) => s.messages.at(-1).steps.filter((x: J) => x.kind === "run");

  it("runs against the repository plus the draft, and keeps what a command changes", async () => {
    files[".gitignore"] = "node_modules/\nignored.txt\n";
    const s = await session();
    replies = [
      '<write path="src/new.js">\nmade\n</write>\n<write path="ignored.txt">\nkept\n</write>\n<run>\ncat src/app.js src/new.js && echo "// done" >> src/app.js && mkdir node_modules && echo x > node_modules/y\n</run>',
      "<run>\nls node_modules && exit 3\n</run>",
      "<done>\nok\n</done>",
    ];
    const done = (await say(s.id)).at(-1).session;
    expect(done.files.map((f: J) => [f.path, f.content])).toEqual([["ignored.txt", "kept\n"], ["src/app.js", files["src/app.js"] + "// done\n"], ["src/new.js", "made\n"]]);
    const steps = ran(done);
    expect(steps[0]).toMatchObject({ ok: true, output: "const a = 1;\nconst b = 2;\nmade\n" });
    expect(steps[1]).toMatchObject({ ok: false, output: "y\n" });
    expect(steps[1].text).toContain("exit 3");
    expect(prompts[1].prompt).toContain("Added to the draft: src/app.js");
    expect(calls.filter((c) => c.path.includes("/tarball/"))).toHaveLength(1);
    expect(calls.find((c) => c.path === "/x")!.auth).toBe("");
  });
  it("does not let a command add credentials or change anything outside the app folder", async () => {
    const s = await session({ kind: "app", root: "apps/x" });
    replies = ["<run>\necho hi >> .github/workflows/ci.yml; echo K=2 > .env; echo x > src/app.js; mkdir -p apps/x; echo ok > apps/x/a.txt; ln -s /etc/passwd apps/x/link\n</run>", "<done>\nok\n</done>"];
    const done = (await say(s.id)).at(-1).session;
    expect(done.files.map((f: J) => f.path)).toEqual([".github/workflows/ci.yml", "apps/x/a.txt"]);
    expect(prompts[1].prompt).toContain("protected or outside the app folder");
    expect(prompts[1].prompt).not.toContain("root:");
  });
  it("undoes, deletes and reloads after a commit", async () => {
    const s = await session();
    replies = [EDIT];
    await say(s.id);
    replies = ["<run>\nprintf 'const a = 1;\\nconst b = 2;\\n' > src/app.js; echo n > n.txt\n</run>", "<done>\nok\n</done>"];
    const d = (await say(s.id)).at(-1).session;
    expect(d.files.map((f: J) => f.path)).toEqual(["n.txt"]);
    await call("admin", "POST", `/code/sessions/${s.id}/ship`, { revision: d.revision });
    replies = ["<run>\ntrue\n</run>", "<done>\nok\n</done>"];
    await say(s.id);
    expect(calls.filter((c) => c.path.includes("/tarball/")).map((c) => c.path.at(-1))).toEqual(["1", "2"]);
    await call("admin", "DELETE", `/code/sessions/${s.id}`);
    expect(destroyed).toEqual([s.id]);
  });
  it("keeps every command's result as JSON with the session, redacted, and removes it with the session", async () => {
    const s = await session();
    const token = "ghp_" + "a".repeat(36);
    replies = [`<run>\necho out-$((1+1)); echo ${token}; echo n > made.txt; exit 3\n</run>`, "<run>\ntrue\n</run>", "<done>\nok\n</done>"];
    await say(s.id);
    const { status, json } = await call("admin", "GET", `/code/sessions/${s.id}/runs`);
    expect(status).toBe(200);
    expect(json.runs).toHaveLength(2);
    expect(json.runs[0]).toMatchObject({ actor: expect.any(String), created_at: expect.any(String), result: { code: 3, timed_out: false, skipped: [] } });
    expect(json.runs[0].result.output).toContain("out-2");
    expect(json.runs[0].result.output).not.toContain(token);
    expect(json.runs[0].result.output).toContain("[GitHub token removed]");
    expect(json.runs[0].command).not.toContain(token);
    expect(json.runs[0].result.files).toEqual([{ path: "made.txt", deleted: false, bytes: 2 }]);
    expect(json.runs[0].result.seconds).toBeGreaterThanOrEqual(0);
    expect(json.runs[1].result.code).toBe(0);
    // Another workspace cannot read them, and they go with the session.
    expect((await call("acme", "GET", `/code/sessions/${s.id}/runs`)).status).toBe(404);
    await call("admin", "DELETE", `/code/sessions/${s.id}`);
    expect((env.CODE_DB as J).raw.prepare("SELECT COUNT(*) AS n FROM cd_runs").get()).toEqual({ n: 0 });
  });
  it("records a run even when the container never answers", async () => {
    const s = await session();
    env.SANDBOX = { getByName: () => ({ fetch: async () => { throw new Error("down"); }, destroy: async () => {}, useGithub: async () => {} }) };
    replies = ["<run>\ntrue\n</run>", "<done>\nok\n</done>"];
    await say(s.id);
    const runs = (await call("admin", "GET", `/code/sessions/${s.id}/runs`)).json.runs;
    expect(runs).toHaveLength(1);
    expect(runs[0].result).toMatchObject({ code: null, output: "", error: expect.stringContaining("did not respond") });
  }, 20_000);
  it("gives commands no Basyrix or GitHub credential, and refuses a download from another host", async () => {
    const s = await session();
    replies = ["<run>\nenv; cat /proc/$PPID/environ | tr '\\0' '\\n'\n</run>", "<done>\nok\n</done>"];
    const out = ran((await say(s.id)).at(-1).session)[0].output;
    expect(out).not.toMatch(/ghs_|VAULT|session=/);
    const other = (await call("admin", "POST", "/code/sessions", { repo: "octo/app", title: "B" })).json;
    tarHost = "https://evil.example";
    files["x"] = "1";
    (env.CODE_DB as J).raw.exec(`UPDATE cd_sessions SET head_sha = '${"3".repeat(40)}' WHERE id = '${other.id}'`);
    replies = ["<run>\ntrue\n</run>"];
    expect((await say(other.id)).at(-1)).toMatchObject({ type: "error" });
  });
  it("is one shell: the folder, variables and functions carry over, even after a failure", async () => {
    const s = await session();
    replies = ["<run>\ncd src; export WHO=me; hi() { echo hi $WHO; }; exit 4\n</run>", "<run>\nbasename $PWD; hi; echo $GH_REPO\n</run>", "<done>\nok\n</done>"];
    const steps = ran((await say(s.id)).at(-1).session);
    expect(steps[0].text).toContain("exit 4");
    expect(steps[1].output).toBe("src\nhi me\nocto/app\n");
  });
  it("ends background processes with the command", async () => {
    const s = await session();
    replies = ["<run>\nsleep 300 & echo started $!\n</run>", "<done>\nok\n</done>"];
    const out = ran((await say(s.id)).at(-1).session)[0].output;
    await new Promise((r) => setTimeout(r, 100));
    // Gone, or dead and waiting to be collected (tini does that in the image).
    let state = "gone";
    try { state = readFileSync(`/proc/${/\d+/.exec(out)![0]}/stat`, "utf8").split(" ")[2]; } catch { /* gone */ }
    expect(["gone", "Z"]).toContain(state);
  });
});

describe("protocol and guards", () => {
  it("does not apply a block that was cut off", () => {
    const r = parseReply('<write path="a.js">\nhalf');
    expect(r.actions).toEqual([]);
    expect(r.problems).toHaveLength(1);
  });
  it("reads a script whole or not at all", () => {
    expect(parseReply("<code>\nconst a = 1;\nreturn a;\n</code>").actions).toEqual([{ kind: "code", source: "const a = 1;\nreturn a;" }]);
    expect(parseReply("<code>\nawait repo.remove('a')").actions).toEqual([]);
    expect(parseReply(`<code>\n${"x".repeat(20_001)}\n</code>`)).toMatchObject({ actions: [], problems: [expect.stringContaining("longer than")] });
  });
  it("needs a find to match once, and keeps CRLF", () => {
    expect(applyEdit("a\na\n", [{ find: "a", replace: "b" }])).toHaveProperty("problem");
    expect(applyEdit("x\r\ny\r\n", [{ find: "x\ny", replace: "p\nq" }])).toEqual({ content: "p\r\nq\r\n" });
  });
  it("merges separate changes and stops at shared ones", () => {
    const b = "1\n2\n3\n4\n5\n6";
    expect(merge3(b, "1\nx\n2\n3\n4\n5\n6", "1\n2\n3\n4\n6")).toBe("1\nx\n2\n3\n4\n6");
    expect(merge3(b, "1\n2\n9\n4\n5\n6", "1\n2\n9\n4\n5\n6\n7")).toBe("1\n2\n9\n4\n5\n6\n7");
    expect(merge3(b, "1\n2\n9\n4\n5\n6", "1\n2\n8\n4\n5\n6")).toBeNull();
    expect(merge3(b, "1\n2\n9\n4\n5\n6", "1\n2\n3\n8\n5\n6")).toBeNull();
  });
  it("rejects unsafe paths", () => {
    for (const p of ["../x", "/x", "a//b", "a/.git/config", ".GIT/x", "a\\b", ".github/workflows/a.yml", "CODEOWNERS", ".env.production", "k.pem"]) expect(writeProblem(p), p).not.toBeNull();
    for (const p of ["src/a.js", ".env.example", "docs/x.md"]) expect(writeProblem(p), p).toBeNull();
  });
  it("only reports secrets that are new", () => {
    const k = "AKIA" + "B".repeat(16);
    expect(newSecrets(k, k)).toEqual([]);
    expect(newSecrets(k)).toEqual([{ kind: "AWS access key", line: 1 }]);
  });
});

describe("the shell's GitHub gateway", () => {
  it("signs requests outside the container, for GitHub and the caller's workspace only", async () => {
    await connect("acme");
    // The installation is looked up on first use, which every session has had by the time its shell starts.
    await call("acme", "GET", "/code/repos");
    const go = (url: string, init: RequestInit = {}, tenant = "acme") => githubGateway(new Request(url, { ...init, headers: { authorization: "token placeholder" } }), env, { tenant });
    const tenant = ((env.CODE_DB as J).raw.prepare("SELECT tenant_id FROM cd_github").get() as J).tenant_id;
    await go("https://api.github.com/repos/octo/app/actions/runs/1", {}, tenant);
    expect(calls.at(-1)!.auth).toBe("Bearer ghs_test");
    const mint = calls.filter((c) => c.path.endsWith("/access_tokens")).at(-1)!;
    expect(mint.body).toEqual({});
    await go("https://github.com/octo/app.git/git-receive-pack", { method: "POST", body: "x" }, tenant).catch(() => {});
    expect((await call("acme", "GET", "/code/audit")).json[0]).toMatchObject({ event: "shell.github", target: "POST /octo/app.git/git-receive-pack" });
    await go("https://api.github.com/repos/octo/app", {}, "someone-else");
    expect(calls.at(-1)!.auth).toBe("");
    for (const u of ["https://github.com/octo/app", "https://example.com/a/b/info/refs", "http://api.github.com/x", "https://api.github.com.evil.example/x"]) expect(authFor(new URL(u)), u).toBeNull();
  });
});
