import { generateKeyPairSync } from "node:crypto";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions, Response as MfResponse, type Request as MfRequest } from "miniflare";
import { afterAll, beforeAll, expect, it } from "vitest";

/**
 * The whole path in the real Workers runtime, with only GitHub, sign-in and Council faked. The other
 * tests run in Node, which accepts things Workers refuse: fetch's redirect: "error" passed there and
 * broke every GitHub call in production.
 */
const HOST = "https://code.basyrix.com";
const PEM = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }) as string;
const b64 = (s: string) => Buffer.from(s).toString("base64");
const FILES: Record<string, string> = { w: "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n", a: "const a = 1;\n" };
type J = any; // eslint-disable-line @typescript-eslint/no-explicit-any
let mf: Miniflare;
const wrote: string[] = [];

function github(req: MfRequest): MfResponse {
  const { pathname: p } = new URL(req.url);
  const ok = (v: unknown) => MfResponse.json(v);
  if (p.endsWith("/conversions")) return ok({ id: 7, slug: "app", pem: PEM, html_url: "https://github.com/x", owner: { login: "octo" } });
  if (p === "/app/installations") return ok([{ id: 9, account: { login: "octo" } }]);
  if (p.endsWith("/access_tokens")) return ok({ token: "t" });
  if (p === "/repos/octo/app") return ok({ full_name: "octo/app", private: true, default_branch: "main" });
  if (p.endsWith("/branches")) return ok([{ name: "main", protected: true }]);
  if (p.endsWith("/pulls") && req.method === "GET") return ok([]);
  if (p.endsWith("/actions/runs")) return ok({ workflow_runs: [] });
  if (p.includes("/branches/basyrix")) return ok({ commit: { sha: "2".repeat(40) }, protected: false });
  if (p.endsWith("/branches/main")) return ok({ commit: { sha: "1".repeat(40) }, protected: true });
  if (p.includes("/commits/v4")) return ok({ sha: "c".repeat(40) });
  if (p.includes("/git/trees/")) return ok({ truncated: false, tree: [{ path: ".github/workflows/ci.yml", mode: "100644", type: "blob", sha: "w", size: 90 }, { path: "a.js", mode: "100644", type: "blob", sha: "a", size: 13 }] });
  if (p.includes("/git/blobs/")) return ok({ content: b64(FILES[p.slice(-1)]) });
  if (p.includes("/git/commits/")) return ok({ tree: { sha: "t0" } });
  if (req.method !== "GET") wrote.push(p);
  if (p.endsWith("/pulls")) return ok({ number: 3, html_url: "https://github.com/octo/app/pull/3" });
  return ok({ sha: "2".repeat(40) });
}

beforeAll(async () => {
  const out = await build({ entryPoints: ["src/index.ts"], bundle: true, format: "esm", write: false, target: "es2022", conditions: ["workerd", "worker", "browser"] });
  mf = new Miniflare(convertV4MiniflareOptions({
    name: "code-api",
    modules: true,
    script: out.outputFiles[0].text,
    compatibilityDate: "2025-04-01",
    compatibilityFlags: ["nodejs_compat"],
    d1Databases: { CODE_DB: "code" },
    bindings: { CODE_VAULT_KEY: "ab".repeat(32) },
    outboundService: github,
    serviceBindings: {
      AUTH_API: (r: MfRequest) => (new URL(r.url).pathname === "/auth/settings" ? MfResponse.json({}) : MfResponse.json({ kind: "session", tenant_id: "t", subject: "u", roles: ["admin"] })),
      COUNCIL_API: (r: MfRequest) =>
        new URL(r.url).pathname === "/council/models"
          ? MfResponse.json({ workers_ai: [{ id: "@cf/m", label: "M", note: "" }], default_members: [{ provider: "workers_ai", model: "@cf/m" }], retired_workers_ai: [] })
          : MfResponse.json({ text: '<edit path="a.js">\n<find>\nconst a = 1;\n</find>\n<replace>\nconst a = 2;\n</replace>\n</edit>\n<done>\nok\n</done>' }),
    },
  } as Parameters<typeof convertV4MiniflareOptions>[0]));
}, 60_000);
afterAll(() => mf?.dispose());

async function call(method: string, path: string, body?: unknown): Promise<{ status: number; json: J; location: string | null }> {
  const r = await mf.dispatchFetch(HOST + path, { method, redirect: "manual", headers: { origin: HOST, cookie: "session=x" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text();
  let json: J = t;
  try { json = JSON.parse(t); } catch { /* a redirect or a stream */ }
  return { status: r.status, json, location: r.headers.get("location") };
}

it("connects, scans, fixes, builds and opens pull requests in workerd", async () => {
  const start = await call("POST", "/code/github/connect", { mode: "write" });
  const back = await call("GET", `/code/github/callback?code=abcdefgh123&state=${new URL(start.json.action).searchParams.get("state")}`);
  expect(back.location).toBe("https://github.com/apps/app/installations/new");
  expect((await call("GET", "/code/me")).json.github.status).toBe("connected");

  const scan = await call("POST", "/code/pipelines/scan", { repo: "octo/app" });
  expect(scan.json.findings.map((f: J) => f.rule)).toContain("unpinned-action");
  const fix = await call("POST", `/code/pipelines/scans/${scan.json.id}/fix`, {});
  const draft = await call("GET", `/code/sessions/${fix.json.id}`);
  expect((await call("POST", `/code/sessions/${fix.json.id}/ship`, { revision: draft.json.revision })).json.session.pr_number).toBe(3);

  expect((await call("GET", `/code/sessions/${fix.json.id}/ci`)).json).toEqual({ state: "ready", runs: [], workflows: [] });

  const s = await call("POST", "/code/sessions", { repo: "octo/app", title: "Change a" });
  const turn = await call("POST", `/code/sessions/${s.json.id}/messages`, { message: "go" });
  const last = JSON.parse(String(turn.json).trim().split("\n").at(-1)!);
  expect(last.session.files[0].content).toBe("const a = 2;\n");
  expect(wrote.filter((p) => p.endsWith("/pulls"))).toHaveLength(1);
}, 60_000);
