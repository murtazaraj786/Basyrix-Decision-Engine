import { describe, expect, it } from "vitest";
import { getOrCreateMainChatThread, postChatMessage, clearChatThread, deleteChatMessage, ChatError, MAIN_CHAT_THREAD_ID, mainChatThreadId } from "../src/chat";
import type { Env } from "../src/env";
import { FakeD1 } from "./fake-d1";
import { CHAT_FALLBACK_MODEL } from "../src/models";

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
    expect(reply.error).toBe(true);
  });
});

/**
 * A stubbed Workers AI binding that records the user-role prompt of every call -- which, for chat,
 * is the rendered transcript. Nothing else can observe what the models were actually shown, and
 * mock mode can't: mockReply ignores the transcript entirely, which is why a green suite said
 * nothing about the transcript being poisoned.
 */
function recordingAi(reply = "noted") {
  const transcripts: string[] = [];
  const AI = {
    run: async (_model: string, options: { messages: { role: string; content: string }[] }) => {
      transcripts.push(options.messages.find((m) => m.role === "user")!.content);
      return { response: reply };
    },
  };
  return { transcripts, env: { AI } as unknown as Env };
}

describe("chat — what the models are shown", () => {
  it("keeps a failed member's error out of the next turn's transcript", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);

    // Turn one: "broken" fails and is recorded; "alpha" answers.
    const failing = { id: "broken", provider: "workers_ai" as const, model: "@cf/test/broken" };
    const alpha = { id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" };
    const firstTurn = recordingAi();
    (firstTurn.env.AI as any).run = async (model: string, options: any) => {
      // No text in either envelope -> ReasonerError. The chat fallback fails too, so the seat ends
      // as a failure notice -- which is what this test is about.
      if (model === "@cf/test/broken" || model === CHAT_FALLBACK_MODEL) return {};
      firstTurn.transcripts.push(options.messages.find((m: any) => m.role === "user").content);
      return { response: "alpha's answer" };
    };
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "first question",
      members: [failing, alpha],
      env: firstTurn.env,
    });

    // Turn two: whatever the models see must not include turn one's failure notice.
    const secondTurn = recordingAi();
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "second question",
      members: [alpha],
      env: secondTurn.env,
    });

    const shown = secondTurn.transcripts[0];
    expect(shown).toContain("alpha's answer"); // real speech is still there
    expect(shown).toContain("second question");
    expect(shown).not.toContain("⚠");
    expect(shown).not.toContain("returned no text");
    expect(shown).not.toContain("broken:");
  });

  it("also withholds poisoned history written before the error flag existed", async () => {
    const db = new FakeD1();
    const thread = await getOrCreateMainChatThread(db as unknown as D1Database);
    // A pre-existing thread: the failure was stored as an ordinary member message, no flag.
    thread.messages.push(
      { id: "1", role: "user", content: "old question", created_at: new Date().toISOString() },
      {
        id: "2",
        role: "member",
        member_id: "council-member-1",
        content: "⚠ workers_ai returned no text from @cf/openai/gpt-oss-20b",
        created_at: new Date().toISOString(),
      }
    );
    await (db as any)
      .prepare("UPDATE chat_threads SET data = ?, updated_at = ? WHERE thread_id = ? AND tenant_id = ?")
      .bind(JSON.stringify(thread), new Date().toISOString(), mainChatThreadId("system"), "system")
      .run();

    const turn = recordingAi();
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "new question",
      members: [{ id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" }],
      env: turn.env,
    });

    expect(turn.transcripts[0]).toContain("old question");
    expect(turn.transcripts[0]).not.toContain("returned no text");
  });

  it("degrades a hung member instead of hanging the turn", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const env = {
      COUNCIL_MEMBER_TIMEOUT_MS: "25",
      AI: { run: (model: string) => (model === "@cf/test/slow" || model === CHAT_FALLBACK_MODEL ? new Promise(() => {}) : Promise.resolve({ response: "quick" })) },
    } as unknown as Env;

    const thread = await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "hi",
      members: [
        { id: "slow", provider: "workers_ai", model: "@cf/test/slow" },
        { id: "quick", provider: "workers_ai", model: "@cf/test/quick" },
      ],
      env,
    });

    expect(thread.messages.find((m) => m.member_id === "slow")!.content).toContain("timed out");
    expect(thread.messages.find((m) => m.member_id === "slow")!.error).toBe(true);
    // The member that answered is unaffected -- the point of the bound.
    expect(thread.messages.find((m) => m.member_id === "quick")!.content).toBe("quick");
  });
});

describe("chat — fallback seat and reasoning controls", () => {
  it("answers a timed-out member's seat with the fallback model and says so", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const env = {
      COUNCIL_MEMBER_TIMEOUT_MS: "25",
      AI: { run: (model: string) => (model === "@cf/openai/gpt-oss-120b" ? new Promise(() => {}) : Promise.resolve({ response: `from ${model}` })) },
    } as unknown as Env;
    const thread = await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "hi",
      members: [{ id: "member-1", provider: "workers_ai", model: "@cf/openai/gpt-oss-120b" }],
      env,
    });
    const reply = thread.messages.find((m) => m.member_id === "member-1")!;
    expect(reply.error).toBeUndefined();
    expect(reply.content).toBe(`from ${CHAT_FALLBACK_MODEL}`);
    expect(reply.answered_by).toBe(CHAT_FALLBACK_MODEL);
    expect(reply.fallback_reason).toMatch(/timed out/);
  });

  it("turns reasoning off for chat on models that support it", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const calls: Record<string, any> = {};
    const env = { AI: { run: async (model: string, options: any) => { calls[model] = options; return { response: "ok" }; } } } as unknown as Env;
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "hi",
      members: [
        { id: "n", provider: "workers_ai", model: "@cf/openai/gpt-oss-20b" },
        { id: "d", provider: "workers_ai", model: "@cf/deepseek-ai/deepseek-v4.1-flash-1214" },
        { id: "l", provider: "workers_ai", model: "@cf/meta/llama-3.3-70b-instruct-fp8-fast" },
      ],
      env,
    });
    expect(calls["@cf/openai/gpt-oss-20b"].reasoning_effort).toBe("low");
    expect(calls["@cf/openai/gpt-oss-20b"].temperature).toBeUndefined();
    expect(calls["@cf/deepseek-ai/deepseek-v4.1-flash-1214"].reasoning_effort).toBe("none");
    expect(calls["@cf/deepseek-ai/deepseek-v4.1-flash-1214"].temperature).toBeUndefined();
    expect(calls["@cf/meta/llama-3.3-70b-instruct-fp8-fast"].reasoning_effort).toBeUndefined();
    expect(calls["@cf/meta/llama-3.3-70b-instruct-fp8-fast"].temperature).toBe(0);
  });
});

describe("chat — clearing the thread", () => {
  it("empties the thread but keeps its id", async () => {
    const db = new FakeD1();
    const created = await getOrCreateMainChatThread(db as unknown as D1Database);
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, { message: "hi", members: MEMBERS, env: mockEnv });

    const cleared = await clearChatThread(db as unknown as D1Database, MAIN_CHAT_THREAD_ID);
    expect(cleared.thread_id).toBe(created.thread_id);
    expect(cleared.messages).toEqual([]);

    // Persisted, not just returned -- a reload must not resurrect the old conversation.
    expect((await getOrCreateMainChatThread(db as unknown as D1Database)).messages).toEqual([]);
  });

  it("drops history the models would otherwise keep seeing", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    const first = recordingAi();
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "the conversation that went badly",
      members: [{ id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" }],
      env: first.env,
    });
    await clearChatThread(db as unknown as D1Database, MAIN_CHAT_THREAD_ID);

    const after = recordingAi();
    await postChatMessage(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, {
      message: "a fresh start",
      members: [{ id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" }],
      env: after.env,
    });
    expect(after.transcripts[0]).not.toContain("went badly");
    expect(after.transcripts[0]).toContain("a fresh start");
  });

  it("is idempotent on an already-empty thread", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database);
    await clearChatThread(db as unknown as D1Database, MAIN_CHAT_THREAD_ID);
    expect((await clearChatThread(db as unknown as D1Database, MAIN_CHAT_THREAD_ID)).messages).toEqual([]);
  });

  it("throws ChatError for an unknown thread rather than creating one", async () => {
    const db = new FakeD1();
    await expect(clearChatThread(db as unknown as D1Database, "does-not-exist")).rejects.toThrow(ChatError);
  });

  it("will not clear another tenant's thread", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(db as unknown as D1Database, "tenant-a");
    await postChatMessage(
      db as unknown as D1Database,
      MAIN_CHAT_THREAD_ID,
      { message: "tenant-a's conversation", members: MEMBERS, env: mockEnv },
      "tenant-a"
    );
    await expect(clearChatThread(db as unknown as D1Database, MAIN_CHAT_THREAD_ID, "tenant-b")).rejects.toThrow(ChatError);
    expect((await getOrCreateMainChatThread(db as unknown as D1Database, "tenant-a")).messages.length).toBeGreaterThan(0);
  });
});

describe("chat — deleting one message", () => {
  const D = (db: FakeD1) => db as unknown as D1Database;

  it("deleting a question removes the whole turn and keeps the others", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(D(db));
    await postChatMessage(D(db), MAIN_CHAT_THREAD_ID, { message: "first question", members: MEMBERS, env: mockEnv });
    const thread = await postChatMessage(D(db), MAIN_CHAT_THREAD_ID, { message: "second question", members: MEMBERS, env: mockEnv });
    const first = thread.messages.find((m) => m.content === "first question")!;

    const after = await deleteChatMessage(D(db), MAIN_CHAT_THREAD_ID, first.id);
    expect(after.messages.some((m) => m.content === "first question")).toBe(false);
    expect(after.messages[0].content).toBe("second question");
    expect(after.messages.filter((m) => m.role === "member").length).toBe(MEMBERS.length);
    // Persisted: a reload doesn't bring it back.
    expect((await getOrCreateMainChatThread(D(db))).messages.length).toBe(after.messages.length);
  });

  it("deleting one reply removes only that reply", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(D(db));
    const thread = await postChatMessage(D(db), MAIN_CHAT_THREAD_ID, { message: "hi", members: MEMBERS, env: mockEnv });
    const reply = thread.messages.find((m) => m.role === "member")!;
    const after = await deleteChatMessage(D(db), MAIN_CHAT_THREAD_ID, reply.id);
    expect(after.messages.length).toBe(thread.messages.length - 1);
    expect(after.messages.some((m) => m.id === reply.id)).toBe(false);
    expect(after.messages[0].content).toBe("hi");
  });

  it("an unknown message id is an error, not a silent no-op", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(D(db));
    await expect(deleteChatMessage(D(db), MAIN_CHAT_THREAD_ID, "nope")).rejects.toThrow(ChatError);
  });

  it("will not delete from another tenant's thread", async () => {
    const db = new FakeD1();
    await getOrCreateMainChatThread(D(db), "tenant-a");
    const thread = await postChatMessage(D(db), MAIN_CHAT_THREAD_ID, { message: "a's question", members: MEMBERS, env: mockEnv }, "tenant-a");
    await expect(deleteChatMessage(D(db), MAIN_CHAT_THREAD_ID, thread.messages[0].id, "tenant-b")).rejects.toThrow(ChatError);
    expect((await getOrCreateMainChatThread(D(db), "tenant-a")).messages.length).toBe(thread.messages.length);
  });
});
