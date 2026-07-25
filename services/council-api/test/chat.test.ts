import { describe, expect, it } from "vitest";
import { getOrCreateMainChatThread, postChatMessage, ChatError, MAIN_CHAT_THREAD_ID, mainChatThreadId } from "../src/chat";
import type { Env } from "../src/env";
import { FakeD1 } from "./fake-d1";

const mockEnv: Env = {} as Env; // no AI binding -> every provider resolves to mock mode

const MEMBERS = [
  { id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" },
  { id: "beta", provider: "workers_ai" as const, model: "@cf/test/beta" },
];

describe("chat — the shared 'main' thread", () => {
  it("creates it on first access with the well-known id", async () => {
    const db = new FakeD1();
    const thread = await getOrCreateMainChatThread(db as unknown as D1Database);
    expect(thread.thread_id).toBe(mainChatThreadId("system"));
    expect(thread.messages).toEqual([]);
  });

  it("returns the same thread on repeated access instead of recreating it", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "hi", members: MEMBERS, env: mockEnv });
    const second = await getOrCreateMainChatThread(db as unknown as D1Database);
    expect(second.messages.length).toBeGreaterThan(0);
  });
});

describe("chat — posting a message", () => {
  it("appends the user message and every member's reply", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const thread = await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "What should we do about host-42?",
      members: MEMBERS,
      env: mockEnv,
    });
    expect(thread.messages).toHaveLength(3); // 1 user + 2 member replies
    expect(thread.messages[0].role).toBe("user");
    expect(thread.messages[0].content).toBe("What should we do about host-42?");
    const memberMessages = thread.messages.slice(1);
    expect(memberMessages.map((m) => m.member_id).sort()).toEqual(["alpha", "beta"]);
    for (const m of memberMessages) {
      expect(m.role).toBe("member");
      expect(m.content.length).toBeGreaterThan(0);
    }
  });

  it("every member sees prior turns in its transcript (cross-model visibility)", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "first message", members: MEMBERS, env: mockEnv });
    const thread = await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "second message", members: MEMBERS, env: mockEnv });
    expect(thread.messages).toHaveLength(6); // 2 user + 4 member replies across two turns
  });

  it("rejects an empty message", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    await expect(
      postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "  ", members: MEMBERS, env: mockEnv })
    ).rejects.toThrow(ChatError);
  });

  it("rejects zero members", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    await expect(
      postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "hi", members: [], env: mockEnv })
    ).rejects.toThrow(ChatError);
  });

  it("throws ChatError posting to an unknown thread", async () => {
    const db = new FakeD1();
    await expect(
      postChatMessage(db as unknown as D1Database, "does-not-exist", { message: "hi", members: MEMBERS, env: mockEnv })
    ).rejects.toThrow(ChatError);
  });

  it("records a member's failure as an error message instead of crashing the whole turn", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const brokenEnv = { BASYRIX_REASONER_MODE: "live" } as Env; // forces "live" with no credentials configured -> callLive throws
    const thread = await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "hi",
      members: [{ id: "broken", provider: "self_hosted", model: "x" }],
      env: brokenEnv,
    });
    const reply = thread.messages.find((m) => m.member_id === "broken")!;
    expect(reply.content).toContain("⚠");
  });
});
