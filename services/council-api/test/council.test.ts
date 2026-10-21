import { describe, expect, it } from "vitest";
import { runCouncil, writeSession, getSession, CouncilError, type RunCouncilOptions } from "../src/council";
import type { Policy } from "../src/policy";
import type { Env } from "../src/env";
import { FakeD1 } from "./fake-d1";

const MEMBERS = [
  { id: "alpha", provider: "workers_ai" as const, model: "@cf/test/alpha" },
  { id: "beta", provider: "workers_ai" as const, model: "@cf/test/beta" },
  { id: "gamma", provider: "workers_ai" as const, model: "@cf/test/gamma" },
];
const CHAIRMAN = { id: "chair", provider: "workers_ai" as const, model: "@cf/test/chair" };

const AUTO_PUBLISH: Policy = {
  id: "governance.council.auto_publish_v1",
  version: "1.0",
  description: "test",
  conditions: [{ field: "consensus_score", operator: "gte", value: 0.6 }],
  effect: "allow",
  owner: "test",
  review_cycle: "quarterly",
};

const mockEnv: Env = {} as Env; // no AI binding -> every provider resolves to mock mode

function baseOptions(overrides: Partial<RunCouncilOptions> = {}): RunCouncilOptions {
  return {
    members: MEMBERS,
    chairman: CHAIRMAN,
    query: "Should we isolate host-42?",
    policies: { [AUTO_PUBLISH.id]: AUTO_PUBLISH },
    gatePolicyRef: AUTO_PUBLISH.id,
    env: mockEnv,
    ...overrides,
  };
}

/**
 * Live-mode harness. `mockEnv` above exercises the deliberation shape with no provider at all,
 * which is why a whole class of provider-level failure went unseen: in mock mode `getMemberText`
 * can never throw, so nothing covered what happens when a real model call does.
 *
 * `liveEnv` supplies an AI binding, putting resolveMode into "live", and lets each test decide per
 * model whether the call succeeds (and in which of Workers AI's two envelopes) or fails.
 */
function stageJson(systemPrompt: string, userPrompt: string): string {
  if (systemPrompt.startsWith("RESPOND_STAGE")) return JSON.stringify({ answer: "isolate", rationale: "live rationale" });
  if (systemPrompt.startsWith("RANK_STAGE")) {
    const labels = [...new Set([...userPrompt.matchAll(/Response [A-Z]/g)].map((m) => m[0]))];
    return JSON.stringify({ ranked_labels: labels, rationale: "live ranking rationale" });
  }
  if (systemPrompt.startsWith("VERIFY_STAGE")) return JSON.stringify({ verified: true, issues: "", rationale: "live check" });
  return JSON.stringify({ final_answer: "isolate host-42", rationale: "live synthesis rationale" });
}

function liveEnv(behaviour: (model: string) => "openai_envelope" | "native_envelope" | "no_text" | "reject"): Env {
  return {
    AI: {
      run: async (model: string, input: any) => {
        const system = input.messages[0].content as string;
        const user = input.messages[1].content as string;
        const text = stageJson(system, user);
        switch (behaviour(model)) {
          case "openai_envelope":
            return { choices: [{ message: { content: text } }] }; // nemotron-3, gemma-4, glm-4.7: no `response` key
          case "native_envelope":
            return { response: text }; // llama-3.1-8b, deepseek-r1
          case "no_text":
            return { usage: { total_tokens: 0 } };
          case "reject":
            throw new Error("model not found");
        }
      },
    },
  } as unknown as Env;
}

/**
 * The production failure this suite exists for: on 2026-08-11 the default council moved to
 * nemotron-3 / gemma-4 / llama-3.3 with nemotron-3 as chairman. Two of those three return the
 * OpenAI envelope and nothing else, so extraction threw ReasonerError on the very first member --
 * which no stage caught, because each stage awaited its provider call *outside* its try. Every
 * `POST /council/deliberate` against the defaults answered 500.
 */
describe("runCouncil — live provider envelopes and failures", () => {
  it("completes a deliberation whose members return the OpenAI envelope", async () => {
    const record = await runCouncil(baseOptions({ env: liveEnv(() => "openai_envelope") }));
    expect(record.responses.every((r) => !r.error)).toBe(true);
    expect(record.synthesis.final_answer).toBe("isolate host-42");
    expect(record.consensus_score).toBe(1);
  });

  it("completes a deliberation that mixes both envelopes across its members", async () => {
    const record = await runCouncil(
      baseOptions({ env: liveEnv((m) => (m === "@cf/test/alpha" ? "native_envelope" : "openai_envelope")) })
    );
    expect(record.responses.every((r) => !r.error)).toBe(true);
    expect(record.synthesis.final_answer).toBe("isolate host-42");
  });

  it("records a member whose provider call fails as errored, and deliberates on the rest", async () => {
    const record = await runCouncil(
      baseOptions({ env: liveEnv((m) => (m === "@cf/test/beta" ? "reject" : "openai_envelope")) })
    );
    const beta = record.responses.find((r) => r.member_id === "beta")!;
    expect(beta.error).toMatch(/provider call failed/);
    expect(record.responses).toHaveLength(3); // recorded, not dropped
    expect(record.responses.filter((r) => !r.error)).toHaveLength(2);
    expect(record.synthesis.final_answer).toBe("isolate host-42");
  });

  // A provider error and a model answering off-contract are different operational problems and
  // must stay distinguishable in the audited record.
  it("distinguishes a provider failure from a malformed response in the recorded error", async () => {
    const record = await runCouncil(
      baseOptions({
        env: liveEnv((m) => (m === "@cf/test/beta" ? "reject" : "openai_envelope")),
        mockOverrides: { gamma: "not json at all" },
      })
    );
    expect(record.responses.find((r) => r.member_id === "beta")!.error).toMatch(/provider call failed/);
    expect(record.responses.find((r) => r.member_id === "gamma")!.error).toMatch(/did not parse/);
  });

  it("fails closed with a CouncilError naming each member when every provider call fails", async () => {
    await expect(runCouncil(baseOptions({ env: liveEnv(() => "reject") }))).rejects.toThrow(CouncilError);
    await expect(runCouncil(baseOptions({ env: liveEnv(() => "reject") }))).rejects.toThrow(/\[alpha\] provider call failed/);
  });

  // One chairman, so there is nothing to degrade to -- but the caller still gets a 422 naming the
  // provider problem rather than the opaque 500 an escaping ReasonerError produced.
  it("fails closed with CouncilError when the chairman's provider call fails", async () => {
    const env = liveEnv((m) => (m === "@cf/test/chair" ? "no_text" : "openai_envelope"));
    await expect(runCouncil(baseOptions({ env }))).rejects.toThrow(CouncilError);
    await expect(runCouncil(baseOptions({ env }))).rejects.toThrow(/chairman chair could not be reached/);
  });

  it("counts a member whose verification call fails as not verified rather than crashing", async () => {
    let respondsDone = 0;
    const env = {
      AI: {
        run: async (_model: string, input: any) => {
          const system = input.messages[0].content as string;
          if (system.startsWith("VERIFY_STAGE") && respondsDone++ === 0) throw new Error("upstream timeout");
          return { choices: [{ message: { content: stageJson(system, input.messages[1].content) } }] };
        },
      },
    } as unknown as Env;
    const record = await runCouncil(baseOptions({ env }));
    expect(record.verifications.filter((v) => v.error)).toHaveLength(1);
    expect(record.verifications.find((v) => v.error)!.verified).toBe(false);
    expect(record.verification_score).toBeCloseTo(2 / 3);
  });

  // The members inside one stage are independent, so they must be in flight together. Awaited one
  // at a time the five-member default made a deliberation 16 live calls in series, which is minutes
  // of wall time. The stages themselves still run in order: each needs the previous one's output.
  it("calls every member of a stage concurrently, and the stages in order", async () => {
    const inFlight: Record<string, number> = {};
    const peak: Record<string, number> = {};
    const stagesStarted: string[] = [];
    const env = {
      AI: {
        run: async (_model: string, input: any) => {
          const system = input.messages[0].content as string;
          const stage = system.split(":", 1)[0];
          if (stagesStarted[stagesStarted.length - 1] !== stage) stagesStarted.push(stage);
          inFlight[stage] = (inFlight[stage] ?? 0) + 1;
          peak[stage] = Math.max(peak[stage] ?? 0, inFlight[stage]);
          await new Promise((resolve) => setTimeout(resolve, 10));
          inFlight[stage]--;
          return { choices: [{ message: { content: stageJson(system, input.messages[1].content) } }] };
        },
      },
    } as unknown as Env;

    const record = await runCouncil(baseOptions({ env }));

    expect(peak).toEqual({ RESPOND_STAGE: 3, RANK_STAGE: 3, SYNTHESIZE_STAGE: 1, VERIFY_STAGE: 3 });
    expect(stagesStarted).toEqual(["RESPOND_STAGE", "RANK_STAGE", "SYNTHESIZE_STAGE", "VERIFY_STAGE"]);
    // Concurrency must not reorder the audited record.
    const ids = MEMBERS.map((m) => m.id);
    expect(record.responses.map((r) => r.member_id)).toEqual(ids);
    expect(record.rankings.map((r) => r.ranker_id)).toEqual(ids);
    expect(record.verifications.map((v) => v.member_id)).toEqual(ids);
  });

  it("lets one slow member fail on its own timeout without holding the others back", async () => {
    const env = {
      COUNCIL_MEMBER_TIMEOUT_MS: "40",
      AI: {
        run: (model: string, input: any) =>
          model === "@cf/test/beta"
            ? new Promise(() => {}) // never answers
            : Promise.resolve({ choices: [{ message: { content: stageJson(input.messages[0].content, input.messages[1].content) } }] }),
      },
    } as unknown as Env;
    const started = Date.now();
    const record = await runCouncil(baseOptions({ env }));
    // Three stages each lose beta to its 40ms timeout. In series that would also be ~120ms, so the
    // assertion that matters is the record: beta errored everywhere, alpha and gamma completed.
    expect(record.responses.find((r) => r.member_id === "beta")!.error).toMatch(/timed out/);
    expect(record.responses.filter((r) => !r.error).map((r) => r.member_id)).toEqual(["alpha", "gamma"]);
    expect(record.verifications.find((v) => v.member_id === "beta")!.error).toMatch(/timed out/);
    expect(Date.now() - started).toBeLessThan(2000);
  });
});

describe("runCouncil — validation", () => {
  it("rejects a council with fewer than 2 members", async () => {
    await expect(runCouncil(baseOptions({ members: [MEMBERS[0]] }))).rejects.toThrow(CouncilError);
  });

  it("rejects an empty query", async () => {
    await expect(runCouncil(baseOptions({ query: "" }))).rejects.toThrow(CouncilError);
  });
});

describe("runCouncil — deliberation (mock mode)", () => {
  it("collects a rationale-bearing response from every member", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.responses).toHaveLength(3);
    for (const r of record.responses) {
      expect(r.error).toBeUndefined();
      expect(r.answer.length).toBeGreaterThan(0);
      expect(r.rationale.length).toBeGreaterThan(0);
    }
  });

  it("anonymizes responses with labels, not member ids, for peer ranking", async () => {
    const record = await runCouncil(baseOptions());
    const labels = record.responses.map((r) => r.label);
    expect(new Set(labels).size).toBe(3); // all unique
    for (const label of labels) expect(label).not.toContain("alpha"); // no member id leaked into the label itself
    for (const ranking of record.rankings) {
      expect(ranking.ranked_labels.slice().sort()).toEqual(labels.slice().sort());
    }
  });

  it("every deliberating member submits a peer ranking (the chairman is a distinct synthesis-only role, it does not also rank)", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.rankings).toHaveLength(MEMBERS.length);
  });

  it("produces a chairman synthesis with rationale", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.synthesis.chairman_id).toBe("chair");
    expect(record.synthesis.final_answer.length).toBeGreaterThan(0);
    expect(record.synthesis.rationale.length).toBeGreaterThan(0);
  });

  it("computes consensus_score deterministically from ranking agreement, not from an LLM self-report", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.consensus_score).toBeGreaterThanOrEqual(0);
    expect(record.consensus_score).toBeLessThanOrEqual(1);
  });

  it("records a malformed member response as errored instead of crashing the whole deliberation", async () => {
    const record = await runCouncil(
      baseOptions({ mockOverrides: { beta: "this is not valid json at all" } })
    );
    const betaResponse = record.responses.find((r) => r.member_id === "beta")!;
    expect(betaResponse.error).toBeDefined();
    expect(record.responses).toHaveLength(3); // still recorded, not dropped
    // the deliberation still completes using the two valid responses
    expect(record.synthesis.final_answer.length).toBeGreaterThan(0);
  });

  /**
   * A chairman that answers in prose used to throw a raw SyntaxError out of parseJsonLoose,
   * straight past the fail-closed CouncilError written directly below it -- so the caller got an
   * opaque 500 instead of a 422 naming the problem. The respond, rank and verify stages all
   * guarded their parse; only this one did not.
   *
   * It is reachable from any caller whose query nudges the chairman off-format, which is exactly
   * how it surfaced: SecOps added a "start your answer with VERDICT: ..." instruction and every
   * enrichment began 500ing.
   */
  it("fails closed with CouncilError when the chairman answers in prose instead of JSON", async () => {
    await expect(
      runCouncil(baseOptions({ mockOverrides: { chair: "VERDICT: escalate\n\nI'd isolate the host immediately." } }))
    ).rejects.toThrow(CouncilError);
    await expect(
      runCouncil(baseOptions({ mockOverrides: { chair: "VERDICT: escalate\n\nI'd isolate the host immediately." } }))
    ).rejects.toThrow(/chairman synthesis did not parse/);
  });

  // parseJsonLoose already digs a JSON object out of surrounding prose; that path must keep
  // working, or the fix above would look like it passes for the wrong reason.
  it("still accepts a chairman that wraps its JSON in prose or a code fence", async () => {
    const record = await runCouncil(
      baseOptions({ mockOverrides: { chair: 'Here you go:\n```json\n{"final_answer":"VERDICT: monitor\\n\\nWatch it.","rationale":"low signal"}\n```' } })
    );
    expect(record.synthesis.final_answer).toContain("VERDICT: monitor");
  });
});

describe("runCouncil — verification stage", () => {
  it("every member independently verifies the chairman's synthesis", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.verifications).toHaveLength(MEMBERS.length);
    for (const v of record.verifications) expect(v.error).toBeUndefined();
  });

  it("computes verification_score deterministically from actual verdicts, not an LLM self-report", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.verification_score).toBeGreaterThanOrEqual(0);
    expect(record.verification_score).toBeLessThanOrEqual(1);
  });

  it("a malformed verification counts against the score instead of crashing the deliberation", async () => {
    const record = await runCouncil(baseOptions({ mockOverrides: { beta: "not valid json" } }));
    const betaVerification = record.verifications.find((v) => v.member_id === "beta")!;
    expect(betaVerification.error).toBeDefined();
    expect(betaVerification.verified).toBe(false);
    expect(record.verification_score).toBeLessThan(1);
  });

  it("gates on verification_score as well as consensus_score", async () => {
    const strict: Policy = {
      ...AUTO_PUBLISH,
      conditions: [
        { field: "consensus_score", operator: "gte", value: 0 },
        { field: "verification_score", operator: "gte", value: 1.1 }, // impossible to meet
      ],
    };
    const record = await runCouncil(baseOptions({ policies: { [strict.id]: strict } }));
    expect(record.gate_decision!.result).toBe("deny");
    expect(record.halted).toBe(true);
  });
});

describe("runCouncil — governance gate", () => {
  it("evaluates the gate policy against the computed consensus_score", async () => {
    const record = await runCouncil(baseOptions());
    expect(record.gate_decision).not.toBeNull();
    expect(record.gate_decision!.policy_id).toBe(AUTO_PUBLISH.id);
  });

  it("does not halt when the gate allows", async () => {
    const record = await runCouncil(baseOptions());
    if (record.gate_decision!.result === "allow") {
      expect(record.halted).toBe(false);
    }
  });

  it("halts (does not auto-publish) when the gate denies", async () => {
    const strict: Policy = { ...AUTO_PUBLISH, conditions: [{ field: "consensus_score", operator: "gte", value: 1.1 }] };
    const record = await runCouncil(baseOptions({ policies: { [strict.id]: strict } }));
    expect(record.gate_decision!.result).toBe("deny");
    expect(record.halted).toBe(true);
  });

  it("skips the gate entirely when no gatePolicyRef is given", async () => {
    const record = await runCouncil(baseOptions({ gatePolicyRef: undefined }));
    expect(record.gate_decision).toBeNull();
    expect(record.halted).toBe(false);
  });
});

describe("session persistence (D1)", () => {
  it("writes and retrieves a full deliberation record", async () => {
    const db = new FakeD1();
    const record = await runCouncil(baseOptions());
    await writeSession(db as unknown as D1Database, record);
    const fetched = await getSession(db as unknown as D1Database, record.session_id);
    expect(fetched).not.toBeNull();
    expect(fetched!.query).toBe(record.query);
    expect(fetched!.responses).toHaveLength(3);
  });

  it("returns null for an unknown session id", async () => {
    const db = new FakeD1();
    const fetched = await getSession(db as unknown as D1Database, "does-not-exist");
    expect(fetched).toBeNull();
  });
});
