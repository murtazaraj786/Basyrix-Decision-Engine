import { beforeEach, describe, expect, it, vi } from "vitest";
import { EXERCISES } from "../src/catalog";
import { sqliteD1 } from "../../../secops/soc-monitor/worker/test/sqlite-d1";

const mocks = vi.hoisted(() => ({ exists: vi.fn(), seed: vi.fn(), repair: vi.fn(), assess: vi.fn(), inspect: vi.fn(), destroy: vi.fn(), cloud: vi.fn(), playgroundSeed: vi.fn() }));
vi.mock("@cloudflare/containers", () => ({ Container: class {} }));
vi.mock("../src/engine", () => ({ PORTS: { aws: 4566, gcp: 4588, azure: 4577, oci: 4599 }, labExists: mocks.exists, seedLab: mocks.seed, repairLab: mocks.repair, assessLab: mocks.assess, inspectLab: mocks.inspect }));
vi.mock("../src/playground", async (original) => ({ ...await original() as any, runCloudRequest: mocks.cloud, seedPlayground: mocks.playgroundSeed }));
import worker from "../src/index";

let ready = false;
const applied = new Set<string>();
function assessment() {
  const objectives = EXERCISES[0].objectives.map((goal) => ({ ...goal, status: applied.has(goal.id) ? "pass" : "fail", detail: "Live control result", severity: "high", remediation: goal.guidance, cis: "1.1" }));
  const passed = objectives.filter((o) => o.status === "pass").length;
  return { objectives, passed, total: objectives.length, score: 100 * passed / objectives.length, complete: passed === objectives.length };
}
beforeEach(() => {
  vi.resetAllMocks(); ready = false; applied.clear();
  mocks.exists.mockImplementation(async () => ready);
  mocks.seed.mockImplementation(async () => { ready = true; applied.clear(); });
  mocks.repair.mockImplementation(async (_provider, action) => { applied.add(action); });
  mocks.assess.mockImplementation(async () => assessment());
  mocks.destroy.mockResolvedValue(undefined);
  mocks.playgroundSeed.mockImplementation(async () => { ready = true; });
  mocks.cloud.mockResolvedValue({ status: 200, body: "test response", passed: true });
  mocks.inspect.mockResolvedValue({ status: 200, body: "{}" });
});
function fixture() {
  const db = sqliteD1();
  const consoleFetch = vi.fn(async () => new Response("<html><head></head><body>Floci console</body></html>", { headers: { "content-type": "text/html" } }));
  const namespace = { getByName: vi.fn(() => ({ fetch: vi.fn(), containerFetch: consoleFetch, destroy: mocks.destroy })) };
  const env: any = {
    LAB_DB: db, AWS_LAB: namespace, GCP_LAB: namespace, AZURE_LAB: namespace, OCI_LAB: namespace,
    AUTH_API: { fetch: async (request: Request) => Response.json({ kind: request.headers.get("x-guest") ? "guest" : "session", tenant_id: request.headers.get("x-tenant") ?? "tenant-a", subject: request.headers.get("x-user") ?? "user-a", roles: ["customer"] }) },
  };
  const send = (path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) => worker.fetch(new Request(`https://labs.basyrix.com/api/labs${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined }), env);
  const start = async () => (await (await send("", "POST", { exercise_id: "aws-foundations" })).json()) as any;
  return { send, start, db, namespace, consoleFetch, consoleSend: (id: string, method = "GET", body?: string | Uint8Array, headers = {}, path = "/") => worker.fetch(new Request("https://sandbox.basyrix.com"+path+"?lab="+id, { method, headers, body }), env) };
}

describe("lab sessions", () => {
  it("lists four providers and scopes sessions to both tenant and learner", async () => {
    const { send, start, namespace } = fixture();
    const catalog = await (await send("")).json() as any;
    expect(catalog.exercises.map((e: any) => e.provider)).toEqual(["aws", "gcp", "azure", "oci"]);
    const created = await start();
    expect(created.status).toBe("starting");
    for (const headers of [{ "x-tenant": "tenant-b" }, { "x-user": "user-b" }]) {
      expect((await send(`/${created.id}`, "GET", undefined, headers)).status).toBe(404);
      expect((await send(`/${created.id}/scan`, "POST", undefined, headers)).status).toBe(404);
    }
    expect(namespace.getByName).not.toHaveBeenCalled();
    expect((await send(`/${created.id}/report`)).status).toBe(409);
    expect((await send(`/${created.id}/fix`, "POST", { objective_id: "unknown" })).status).toBe(400);
    expect((await send(`/${created.id}/end`, "POST")).status).toBe(200);
    expect(mocks.destroy).toHaveBeenCalledOnce();
    expect((await send(`/${created.id}/scan`, "POST")).status).toBe(409);
  });

  it("enforces daily starts and refuses guests and cross-origin writes", async () => {
    const { send } = fixture();
    expect((await send("", "GET", undefined, { "x-guest": "1" })).status).toBe(403);
    expect((await send("", "POST", { exercise_id: "aws-foundations" }, { origin: "https://other.example" })).status).toBe(403);
    for (const id of ["aws-foundations", "gcp-exposure", "azure-guardrails", "oci-guardrails"]) expect((await send("", "POST", { exercise_id: id })).status).toBe(201);
    expect((await send("", "POST", { exercise_id: "aws-foundations" })).status).toBe(409);
    const rows = await (await send("")).json() as any;
    await send(`/${rows.sessions.find((s: any) => s.exercise_id === "oci-guardrails").id}/end`, "POST");
    expect((await send("", "POST", { exercise_id: "oci-guardrails" })).status).toBe(429);
    expect((await (await send("")).json() as any).sessions).toHaveLength(4);
  });

  it("allows only one active session when starts race", async () => {
    const { send } = fixture();
    const responses = await Promise.all([send("", "POST", { exercise_id: "aws-foundations" }), send("", "POST", { exercise_id: "aws-foundations" })]);
    expect(responses.map((r) => r.status).sort()).toEqual([201, 409]);
  });

  it("replays durable repairs after a container restart and retains completion evidence", async () => {
    const { send, start } = fixture();
    const created = await start();
    expect((await send(`/${created.id}/fix`, "POST", { objective_id: "bucket-policy" })).status).toBe(200);
    ready = false; applied.clear();
    const recovered = await (await send(`/${created.id}/scan`, "POST")).json() as any;
    expect(mocks.seed).toHaveBeenCalledTimes(2);
    expect(recovered.results.objectives[0].status).toBe("pass");
    expect(recovered.actions).toEqual(["bucket-policy"]);
    for (const objective of EXERCISES[0].objectives.slice(1)) await send(`/${created.id}/fix`, "POST", { objective_id: objective.id });
    const complete = await (await send(`/${created.id}/scan`, "POST")).json() as any;
    expect(complete.status).toBe("complete");
    expect(complete.score).toBe(100);
    await send(`/${created.id}/end`, "POST");
    const ended = await (await send(`/${created.id}`)).json() as any;
    expect(ended.status).toBe("ended");
    expect(ended.results.complete).toBe(true);
    const report = await send(`/${created.id}/report`);
    expect(report.headers.get("content-disposition")).toContain("attachment");
    expect((await report.json() as any).assessment.complete).toBe(true);
  });

  it("serializes scans and repairs and allows only curriculum inspection targets", async () => {
    const { send, start } = fixture();
    const created = await start();
    let finish!: (result: ReturnType<typeof assessment>) => void;
    mocks.assess.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    const scanning = send(`/${created.id}/scan`, "POST");
    await vi.waitFor(() => expect(mocks.assess).toHaveBeenCalled());
    expect((await send(`/${created.id}/end`, "POST")).status).toBe(409);
    expect((await send(`/${created.id}/fix`, "POST", { objective_id: "network" })).status).toBe(409);
    finish(assessment());
    expect((await scanning).status).toBe(200);
    expect((await send(`/${created.id}/inspect`, "POST", { path: "https://example.test" })).status).toBe(400);
    expect((await send(`/${created.id}/inspect`, "POST", { path: "/basyrix-lab-bucket?policy" })).status).toBe(200);
    expect(mocks.inspect).toHaveBeenCalledOnce();
  });

  it("rejects large bodies and prevents an expired scan from reopening an ended session", async () => {
    const { send, start, db } = fixture();
    expect((await send("", "POST", { exercise_id: "aws-foundations", extra: "x".repeat(17000) })).status).toBe(413);
    const created = await start();
    let finish!: (result: ReturnType<typeof assessment>) => void;
    mocks.assess.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    const scanning = send(`/${created.id}/scan`, "POST");
    await vi.waitFor(() => expect(mocks.assess).toHaveBeenCalled());
    db.raw.prepare("UPDATE training_lab_sessions SET operation_until=0 WHERE id=?").run(created.id);
    expect((await send(`/${created.id}/end`, "POST")).status).toBe(200);
    finish(assessment());
    expect((await scanning).status).toBe(409);
    expect((await (await send(`/${created.id}`)).json() as any).status).toBe("ended");
  });
});

it("provides isolated engineering accounts, journals writes, stops on a failed test, and restores ordered requests", async () => {
  const { send } = fixture();
  const created = await (await send("", "POST", { exercise_id: "aws-playground" })).json() as any;
  expect((await send(`/${created.id}/deploy`, "POST", { name: "test", requests: [{ method: "PUT", path: "/engineering-storage", service: "s3" }] }, { "x-tenant": "tenant-b" })).status).toBe(404);
  const plan = { name: "Object round trip", requests: [
    { method: "PUT", path: "/engineering-storage", service: "s3" },
    { method: "GET", path: "/engineering-storage/object", service: "s3", expected_status: 200 },
    { method: "DELETE", path: "/engineering-storage", service: "s3" },
  ] };
  mocks.cloud.mockResolvedValueOnce({ status: 200, passed: true }).mockResolvedValueOnce({ status: 404, passed: false });
  const result = await (await send(`/${created.id}/deploy`, "POST", plan)).json() as any;
  expect(result).toMatchObject({ passed: false, completed: 2, total: 3 });
  expect(mocks.playgroundSeed).toHaveBeenCalledOnce(); expect(mocks.seed).not.toHaveBeenCalled(); expect(mocks.cloud).toHaveBeenCalledTimes(2);
  const journal = await (await send(`/${created.id}/playground`)).json() as any;
  expect(journal.operations).toHaveLength(1); expect(journal.operations[0].request.path).toBe("/engineering-storage");
  ready = false;
  await send(`/${created.id}/deploy`, "POST", { name: "Inspect", requests: [plan.requests[1]] });
  expect(mocks.playgroundSeed).toHaveBeenCalledTimes(2); expect(mocks.cloud.mock.calls[2][1].path).toBe("/engineering-storage");
  expect((await send(`/${created.id}/scan`, "POST")).status).toBe(400);
  await send(`/${created.id}/end`, "POST"); expect((await send(`/${created.id}/deploy`, "POST", plan)).status).toBe(409);
});
it("requires a session for pricing and rejects unsupported selections before fetching", async () => {
  const { send } = fixture();
  expect((await send('/pricing', 'GET', undefined, { 'x-guest': '1' })).status).toBe(403);
  expect((await send('/pricing', 'POST', { provider: 'aws', region: 'invalid', service: 'compute' })).status).toBe(400);
  const result = await (await send('/pricing', 'POST', { provider: 'gcp', region: 'us-central1', service: 'compute' })).json() as any;
  expect(result.status).toBe('unavailable'); expect(result.setup_required).toContain('GCP_PRICING_API_KEY');
});

it("authenticates and owns the embedded console, rejects ended sessions and never forwards portal credentials", async()=>{
 const {start,send,consoleSend,consoleFetch}=fixture(); const row=await start();
 expect((await consoleSend(row.id,"GET",undefined,{"x-tenant":"other"})).status).toBe(404);
 expect((await consoleSend(row.id,"GET",undefined,{"x-user":"other"})).status).toBe(404);
 expect((await consoleSend(row.id,"GET",undefined,{"x-guest":"1"})).status).toBe(403);
 expect((await consoleSend(row.id,"POST","{}",{origin:"https://evil.invalid"})).status).toBe(403);
 const response=await consoleSend(row.id,"GET",undefined,{cookie:"portal=secret",authorization:"Bearer private"});
 expect(response.status).toBe(200);expect(await response.text()).toContain("url.searchParams.set('lab',lab)");
 const forwarded=consoleFetch.mock.calls[0][0] as Request;
 expect(forwarded.headers.has('cookie')).toBe(false);expect(forwarded.headers.has('authorization')).toBe(false);
 await send('/'+row.id+'/end','POST');expect((await consoleSend(row.id)).status).toBe(410);
});

it("journals exact console payloads, invalidates stale scores, and replays them after idle restart",async()=>{
 const {start,send,consoleSend,consoleFetch,db}=fixture(); const row=await start();
 await send('/'+row.id+'/scan','POST');
 const bytes=new Uint8Array([0,255,128,10]);
 consoleFetch.mockResolvedValueOnce(Response.json({id:'uploaded'},{status:201}));
 expect((await consoleSend(row.id,'POST',bytes,{origin:'https://sandbox.basyrix.com','content-type':'application/octet-stream'},'/api/clouds/aws/services/storage/resources/test/objects')).status).toBe(201);
 const forwarded=consoleFetch.mock.calls[0][0] as Request;
 expect(new Uint8Array(await forwarded.arrayBuffer())).toEqual(bytes);
 expect(forwarded.headers.get('content-length')).toBe('4');
 expect((await (await send('/'+row.id)).json() as any).score).toBeNull();
 const operation=JSON.parse(db.raw.prepare('SELECT operation_json FROM training_lab_operations WHERE session_id=?').get(row.id).operation_json);
 expect(operation.console.body_encoding).toBe('base64');
 ready=false;
 await consoleSend(row.id);
 expect(mocks.seed).toHaveBeenCalledTimes(2);
 const replayed=consoleFetch.mock.calls[1][0] as Request;
 expect(new Uint8Array(await replayed.arrayBuffer())).toEqual(bytes);
});
