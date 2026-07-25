import { describe, expect, it } from "vitest";
import {
  listWorkflows,
  createWorkflow,
  getWorkflow,
  updateWorkflow,
  deleteWorkflow,
  addRun,
  listRuns,
  StoreError,
} from "../src/store";
import { FakeD1 } from "./fake-d1";

const WORKFLOW = { id: "wf-1", name: "SOC Alert Triage", trigger: { type: "event" }, steps: [] };

describe("store — saved workflow CRUD", () => {
  it("creates a workflow and retrieves it by id", async () => {
    const db = new FakeD1();
    const saved = await createWorkflow(db as unknown as D1Database, {
      name: "SOC Alert Triage",
      trigger_event: "{}",
      workflow: WORKFLOW,
    });
    expect(saved.id).toBeDefined();
    const fetched = await getWorkflow(db as unknown as D1Database, saved.id);
    expect(fetched).not.toBeNull();
    expect(fetched!.name).toBe("SOC Alert Triage");
    expect(fetched!.workflow).toEqual(WORKFLOW);
  });

  it("returns null for an unknown id", async () => {
    const db = new FakeD1();
    expect(await getWorkflow(db as unknown as D1Database, "nope")).toBeNull();
  });

  it("lists workflows newest-updated first", async () => {
    const db = new FakeD1();
    const a = await createWorkflow(db as unknown as D1Database, { name: "A", trigger_event: "{}", workflow: {} });
    await new Promise((r) => setTimeout(r, 2));
    const b = await createWorkflow(db as unknown as D1Database, { name: "B", trigger_event: "{}", workflow: {} });
    const list = await listWorkflows(db as unknown as D1Database);
    expect(list.map((w) => w.id)).toEqual([b.id, a.id]);
  });


  it("does not return another tenant's saved workflow", async () => {
    const db = new FakeD1();
    const a = await createWorkflow(db as unknown as D1Database, { name: "A", trigger_event: "{}", workflow: {} }, "tenant-a");
    const b = await createWorkflow(db as unknown as D1Database, { name: "B", trigger_event: "{}", workflow: {} }, "tenant-b");

    expect(await getWorkflow(db as unknown as D1Database, a.id, "tenant-b")).toBeNull();
    expect(await listWorkflows(db as unknown as D1Database, "tenant-a")).toEqual([
      expect.objectContaining({ id: a.id, tenant_id: "tenant-a" }),
    ]);
    expect(await listWorkflows(db as unknown as D1Database, "tenant-b")).toEqual([
      expect.objectContaining({ id: b.id, tenant_id: "tenant-b" }),
    ]);
  });

  it("updates a workflow's name and definition", async () => {
    const db = new FakeD1();
    const saved = await createWorkflow(db as unknown as D1Database, { name: "old", trigger_event: "{}", workflow: WORKFLOW });
    const updated = await updateWorkflow(db as unknown as D1Database, saved.id, { name: "new", workflow: { ...WORKFLOW, name: "renamed" } });
    expect(updated.name).toBe("new");
    expect((updated.workflow as any).name).toBe("renamed");
  });

  it("throws StoreError updating an unknown id", async () => {
    const db = new FakeD1();
    await expect(updateWorkflow(db as unknown as D1Database, "nope", { name: "x" })).rejects.toThrow(StoreError);
  });

  it("deletes a workflow and its run history", async () => {
    const db = new FakeD1();
    const saved = await createWorkflow(db as unknown as D1Database, { name: "x", trigger_event: "{}", workflow: {} });
    await addRun(db as unknown as D1Database, saved.id, { halted: false, summary: "ok" });
    await deleteWorkflow(db as unknown as D1Database, saved.id);
    expect(await getWorkflow(db as unknown as D1Database, saved.id)).toBeNull();
    await expect(listRuns(db as unknown as D1Database, saved.id)).rejects.toThrow(StoreError);
  });

  it("throws StoreError deleting an unknown id", async () => {
    const db = new FakeD1();
    await expect(deleteWorkflow(db as unknown as D1Database, "nope")).rejects.toThrow(StoreError);
  });
});

describe("store — run history", () => {
  it("logs a run against a saved workflow", async () => {
    const db = new FakeD1();
    const saved = await createWorkflow(db as unknown as D1Database, { name: "x", trigger_event: "{}", workflow: {} });
    const run = await addRun(db as unknown as D1Database, saved.id, { halted: false, summary: "3/3 steps ok" });
    expect(run.workflow_id).toBe(saved.id);
    expect(run.halted).toBe(false);
  });

  it("throws StoreError logging a run against an unknown workflow", async () => {
    const db = new FakeD1();
    await expect(addRun(db as unknown as D1Database, "nope", { halted: false, summary: "x" })).rejects.toThrow(StoreError);
  });

  it("lists runs newest first", async () => {
    const db = new FakeD1();
    const saved = await createWorkflow(db as unknown as D1Database, { name: "x", trigger_event: "{}", workflow: {} });
    const first = await addRun(db as unknown as D1Database, saved.id, { halted: false, summary: "first" });
    await new Promise((r) => setTimeout(r, 2));
    const second = await addRun(db as unknown as D1Database, saved.id, { halted: true, summary: "second" });
    const runs = await listRuns(db as unknown as D1Database, saved.id);
    expect(runs.map((r) => r.id)).toEqual([second.id, first.id]);
  });

  it("throws StoreError listing runs for an unknown workflow", async () => {
    const db = new FakeD1();
    await expect(listRuns(db as unknown as D1Database, "nope")).rejects.toThrow(StoreError);
  });
});
