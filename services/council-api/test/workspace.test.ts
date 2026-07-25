import { describe, expect, it } from "vitest";
import {
  createWorkspace,
  getWorkspace,
  getOrCreateMainWorkspace,
  MAIN_WORKSPACE_ID,
  addContext,
  addTask,
  updateTask,
  decomposeGoal,
  WorkspaceError,
} from "../src/workspace";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

describe("workspace — CRUD", () => {
  it("creates a workspace with participants and empty context/tasks", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "Incident 42", participants: ["alice", "council"] });
    expect(ws.name).toBe("Incident 42");
    expect(ws.participants).toEqual(["alice", "council"]);
    expect(ws.context).toEqual([]);
    expect(ws.tasks).toEqual([]);
  });

  it("retrieves a created workspace by id", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: [] });
    const fetched = await getWorkspace(db as unknown as D1Database, ws.workspace_id);
    expect(fetched).not.toBeNull();
    expect(fetched!.name).toBe("test");
  });

  it("returns null for an unknown workspace id", async () => {
    const db = new FakeD1();
    expect(await getWorkspace(db as unknown as D1Database, "nope")).toBeNull();
  });
});

describe("workspace — the shared 'main' workspace", () => {
  it("creates it on first access with the well-known id", async () => {
    const db = new FakeD1();
    const ws = await getOrCreateMainWorkspace(db as unknown as D1Database);
    expect(ws.workspace_id).toBe(`${MAIN_WORKSPACE_ID}:system`);
  });

  it("returns the same workspace on repeated access instead of recreating it", async () => {
    const db = new FakeD1();
    const first = await getOrCreateMainWorkspace(db as unknown as D1Database);
    await addTask(db as unknown as D1Database, first.workspace_id, { title: "already here" });
    const second = await getOrCreateMainWorkspace(db as unknown as D1Database);
    expect(second.workspace_id).toBe(`${MAIN_WORKSPACE_ID}:system`);
    expect(second.tasks).toHaveLength(1);
  });

  it("keeps each tenant's main workspace separate", async () => {
    const db = new FakeD1();
    const tenantA = await getOrCreateMainWorkspace(db as unknown as D1Database, "tenant-a");
    await addTask(db as unknown as D1Database, tenantA.workspace_id, { title: "tenant A task" }, "tenant-a");

    const tenantB = await getOrCreateMainWorkspace(db as unknown as D1Database, "tenant-b");

    expect(tenantA.workspace_id).toBe("main:tenant-a");
    expect(tenantB.workspace_id).toBe("main:tenant-b");
    expect(tenantB.tasks).toHaveLength(0);
  });
});

describe("workspace — shared context (@-mention style references)", () => {
  it("appends a context entry, attributed to whoever added it", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: ["alice"] });
    const updated = await addContext(db as unknown as D1Database, ws.workspace_id, {
      type: "note",
      content: "Host-42 flagged by SecOps at 09:14",
      added_by: "alice",
    });
    expect(updated.context).toHaveLength(1);
    expect(updated.context[0].added_by).toBe("alice");
    expect(updated.context[0].content).toContain("Host-42");
  });

  it("throws WorkspaceError when adding context to an unknown workspace", async () => {
    const db = new FakeD1();
    await expect(
      addContext(db as unknown as D1Database, "nope", { type: "note", content: "x", added_by: "alice" })
    ).rejects.toThrow(WorkspaceError);
  });
});

describe("workspace — tasks", () => {
  it("adds a task defaulting to pending status", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: [] });
    const updated = await addTask(db as unknown as D1Database, ws.workspace_id, { title: "Isolate host-42" });
    expect(updated.tasks).toHaveLength(1);
    expect(updated.tasks[0].status).toBe("pending");
  });

  it("updates a task's status and assignment", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: [] });
    const withTask = await addTask(db as unknown as D1Database, ws.workspace_id, { title: "Isolate host-42" });
    const taskId = withTask.tasks[0].id;
    const updated = await updateTask(db as unknown as D1Database, ws.workspace_id, taskId, { status: "in_progress", assigned_to: "council" });
    expect(updated.tasks[0].status).toBe("in_progress");
    expect(updated.tasks[0].assigned_to).toBe("council");
  });

  it("throws WorkspaceError updating an unknown task id", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: [] });
    await expect(
      updateTask(db as unknown as D1Database, ws.workspace_id, "no-such-task", { status: "done" })
    ).rejects.toThrow(WorkspaceError);
  });
});

describe("workspace — goal decomposition via the council (Tutti's 'goal to tasks', deliberated rather than single-model)", () => {
  const mockEnv: Env = {} as Env; // mock mode, no credentials needed
  const members = [
    { id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" },
    { id: "beta", provider: "workers_ai" as const, model: "@cf/test/beta" },
  ];
  const chairman = { id: "chair", provider: "workers_ai" as const, model: "@cf/test/chair" };

  it("runs a council deliberation on the goal and adds the synthesized breakdown as a task", async () => {
    const db = new FakeD1();
    const ws = await createWorkspace(db as unknown as D1Database, { name: "test", participants: [] });
    const { workspace, session } = await decomposeGoal(db as unknown as D1Database, ws.workspace_id, {
      goal: "Respond to the host-42 alert end to end",
      members,
      chairman,
      env: mockEnv,
    });
    expect(workspace.tasks.length).toBeGreaterThan(0);
    expect(workspace.context.some((c) => c.type === "council_session" && c.content === session.session_id)).toBe(true);
  });
});
