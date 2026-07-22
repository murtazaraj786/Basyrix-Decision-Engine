import { describe, expect, it, vi, afterEach } from "vitest";
import { providerConfigured, resolveMode, callLive, ReasonerError, type CouncilMember } from "../src/reasoners";
import type { Env } from "../src/env";

describe("providerConfigured", () => {
  it("workers_ai is configured only when AI binding is present", () => {
    expect(providerConfigured({ AI: {} } as unknown as Env, "workers_ai")).toBe(true);
    expect(providerConfigured({} as Env, "workers_ai")).toBe(false);
  });

  it("self_hosted is configured only when BASYRIX_LLM_BASE_URL is set", () => {
    expect(providerConfigured({ BASYRIX_LLM_BASE_URL: "https://x" } as Env, "self_hosted")).toBe(true);
    expect(providerConfigured({} as Env, "self_hosted")).toBe(false);
  });

  it("azure_foundry needs both endpoint and api key", () => {
    expect(providerConfigured({ AZURE_FOUNDRY_ENDPOINT: "https://x", AZURE_FOUNDRY_API_KEY: "k" } as Env, "azure_foundry")).toBe(true);
    expect(providerConfigured({ AZURE_FOUNDRY_ENDPOINT: "https://x" } as Env, "azure_foundry")).toBe(false);
  });

  it("openrouter is configured only when OPENROUTER_API_KEY is set", () => {
    expect(providerConfigured({ OPENROUTER_API_KEY: "k" } as Env, "openrouter")).toBe(true);
    expect(providerConfigured({} as Env, "openrouter")).toBe(false);
  });
});

describe("resolveMode", () => {
  it("auto resolves to live when the provider is configured", () => {
    expect(resolveMode({ AI: {} } as unknown as Env, "workers_ai")).toBe("live");
  });

  it("auto resolves to mock when the provider is not configured", () => {
    expect(resolveMode({} as Env, "workers_ai")).toBe("mock");
  });

  it("an explicit mode is never overridden", () => {
    expect(resolveMode({ AI: {}, BASYRIX_REASONER_MODE: "mock" } as unknown as Env, "workers_ai")).toBe("mock");
    expect(resolveMode({ BASYRIX_REASONER_MODE: "live" } as Env, "workers_ai")).toBe("live");
  });
});

describe("callLive", () => {
  const member: CouncilMember = { id: "m1", provider: "self_hosted", model: "test-model" };
  const fetchMock = vi.fn();
  afterEach(() => {
    fetchMock.mockReset();
    vi.unstubAllGlobals();
  });

  it("calls the self_hosted chat/completions endpoint and returns the message content", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ choices: [{ message: { content: "hello" } }] }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const env: Env = { BASYRIX_LLM_BASE_URL: "https://x", BASYRIX_LLM_API_KEY: "k" } as Env;
    const text = await callLive(env, member, "system", "user");
    expect(text).toBe("hello");
    expect(fetchMock).toHaveBeenCalledWith("https://x/chat/completions", expect.any(Object));
  });

  it("throws ReasonerError on a non-ok HTTP response", async () => {
    fetchMock.mockResolvedValue(new Response("server error", { status: 500 }));
    vi.stubGlobal("fetch", fetchMock);
    const env: Env = { BASYRIX_LLM_BASE_URL: "https://x" } as Env;
    await expect(callLive(env, member, "system", "user")).rejects.toThrow(ReasonerError);
  });

  it("throws ReasonerError when self_hosted has no BASYRIX_LLM_BASE_URL", async () => {
    const env: Env = {} as Env;
    await expect(callLive(env, member, "system", "user")).rejects.toThrow(/BASYRIX_LLM_BASE_URL/);
  });

  it("openrouter calls openrouter.ai with the member's model", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ choices: [{ message: { content: "openrouter reply" } }] }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const orMember: CouncilMember = { id: "m2", provider: "openrouter", model: "openai/gpt-5" };
    const env: Env = { OPENROUTER_API_KEY: "k" } as Env;
    const text = await callLive(env, orMember, "system", "user");
    expect(text).toBe("openrouter reply");
    expect(fetchMock).toHaveBeenCalledWith("https://openrouter.ai/api/v1/chat/completions", expect.any(Object));
  });
});
