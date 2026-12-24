import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { WORKERS_AI_TEXT_MODELS, CHAT_FALLBACK_MODEL, reasoningParams, hostedModel, RETIRED_WORKERS_AI_MODELS, UNLISTED_WORKERS_AI_MODELS, retiredWorkersAiModelIds } from "../src/models";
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
    expect(new Set(seated).size).toBe(seated.length);
    expect(seated.filter((model) => hostedModel(model)?.paid)).toEqual([
      "@cf/zai-org/glm-5.3", "@cf/deepseek-ai/deepseek-v4.1-flash-1214",
    ]);
    expect(hostedModel(CHAT_FALLBACK_MODEL)?.paid).not.toBe(true);
  });

  it("never offers retired model selections and detects stale Workers AI choices only", () => {
    const active = new Set(WORKERS_AI_TEXT_MODELS.map(({ id }) => id));
    for (const id of [...RETIRED_WORKERS_AI_MODELS, ...UNLISTED_WORKERS_AI_MODELS]) expect(active.has(id), id).toBe(false);
    for (const id of UNLISTED_WORKERS_AI_MODELS) expect(retiredWorkersAiModelIds([{ provider: "workers_ai", model: id }])).toEqual([]);
    const retired = "@cf/deepseek-ai/deepseek-v4-pro-0813";
    expect(retiredWorkersAiModelIds([
      { provider: "workers_ai", model: retired },
      { provider: "workers_ai", model: retired },
      { provider: "openrouter", model: retired },
      { provider: "workers_ai", model: DEFAULT_CHAIRMAN.model },
    ])).toEqual([retired]);
    expect(retiredWorkersAiModelIds([{provider:"openrouter", model:retired}, null])).toEqual([]);
  });

  it("synchronizes catalogue and defaults across the API, designer and generated settings", () => {
    const settings = readFileSync(new URL("../../../frontends/shared/frontend.js", import.meta.url), "utf8");
    const designer = readFileSync(new URL("../../../app/council.html", import.meta.url), "utf8");
    const extract = (source: string, name: string) => {
      const start = source.indexOf(name + " = [");
      expect(start, name).toBeGreaterThanOrEqual(0);
      const block = source.slice(start, source.indexOf("];", start));
      return [...block.matchAll(/"(@cf\/[^"]+)"/g)].map((m) => m[1]);
    };
    expect(extract(settings, "CF_MODELS")).toEqual(WORKERS_AI_TEXT_MODELS.map((m) => m.id));
    expect(extract(settings, "DEFAULT_COUNCIL_MODELS")).toEqual(DEFAULT_MEMBERS.map((m) => m.model));
    expect(extract(designer, "DEFAULT_MEMBERS")).toEqual(DEFAULT_MEMBERS.map((m) => m.model));
    for (const source of [settings, designer]) expect(source).toContain('DEFAULT_CHAIRMAN_MODEL = "' + DEFAULT_CHAIRMAN.model + '"');
  });

  it("keeps deliberation thinking on but low, and chat thinking off where the model allows", () => {
    expect(reasoningParams("@cf/deepseek-ai/deepseek-v4.1-flash-1214", "deliberate")).toEqual({ reasoning_effort: "low" });
    expect(reasoningParams("@cf/deepseek-ai/deepseek-v4.1-flash-1214", "chat")).toEqual({ reasoning_effort: "none" });
    expect(reasoningParams("@cf/openai/gpt-oss-120b", "chat")).toEqual({ reasoning_effort: "low" });
    expect(reasoningParams("@cf/unknown/model", "chat")).toEqual({});
  });
});
