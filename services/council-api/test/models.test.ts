import { describe, expect, it } from "vitest";
import { WORKERS_AI_TEXT_MODELS, CHAT_FALLBACK_MODEL, reasoningParams, hostedModel } from "../src/models";
import { DEFAULT_MEMBERS, DEFAULT_CHAIRMAN } from "../src/data";

describe("hosted model catalogue", () => {
  it("has unique, well-formed Workers AI ids", () => {
    const ids = WORKERS_AI_TEXT_MODELS.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^@cf\/[a-z0-9-]+\/[A-Za-z0-9.\-]+$/);
  });

  it("seats only catalogued models by default, all from different models", () => {
    const seated = [...DEFAULT_MEMBERS, DEFAULT_CHAIRMAN].map((m) => m.model);
    for (const model of [...seated, CHAT_FALLBACK_MODEL]) expect(hostedModel(model), model).toBeDefined();
    const members = DEFAULT_MEMBERS.map((m) => m.model);
    expect(new Set(members).size).toBe(members.length);
  });

  it("keeps deliberation thinking on but low, and chat thinking off where the model allows", () => {
    expect(reasoningParams("@cf/nvidia/nemotron-3-120b-a12b", "deliberate")).toEqual({ chat_template_kwargs: { enable_thinking: true, low_effort: true } });
    expect(reasoningParams("@cf/deepseek-ai/deepseek-v4-pro-0813", "deliberate")).toEqual({ reasoning_effort: "low" });
    expect(reasoningParams("@cf/openai/gpt-oss-120b", "chat")).toEqual({ reasoning_effort: "low" });
    expect(reasoningParams("@cf/unknown/model", "chat")).toEqual({});
  });
});
