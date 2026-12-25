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

  it("anthropic is configured only when ANTHROPIC_API_KEY is set", () => {
    expect(providerConfigured({ ANTHROPIC_API_KEY: "k" } as Env, "anthropic")).toBe(true);
    expect(providerConfigured({} as Env, "anthropic")).toBe(false);
  });

  it("openai is configured only when OPENAI_API_KEY is set", () => {
    expect(providerConfigured({ OPENAI_API_KEY: "k" } as Env, "openai")).toBe(true);
    expect(providerConfigured({} as Env, "openai")).toBe(false);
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

  describe("Azure Foundry lifecycle", () => {
    const azureMember: CouncilMember = { id: "azure", provider: "azure_foundry", model: "deployment-name" };
    function azureEnv(endpoint: string, version?: string): Env {
      return { AZURE_FOUNDRY_ENDPOINT: endpoint, AZURE_FOUNDRY_API_KEY: "test-key", AZURE_FOUNDRY_API_VERSION: version } as Env;
    }
    function reply() {
      fetchMock.mockResolvedValue(new Response(JSON.stringify({ choices: [{ message: { content: "azure reply" } }] })));
      vi.stubGlobal("fetch", fetchMock);
    }
    it.each([
      ["https://resource.services.ai.azure.com", "https://resource.services.ai.azure.com/openai/v1/chat/completions"],
      ["https://resource.services.ai.azure.com/models/", "https://resource.services.ai.azure.com/openai/v1/chat/completions"],
      ["https://resource.openai.azure.com/", "https://resource.openai.azure.com/openai/v1/chat/completions"],
      ["https://gateway.example/openai/v1/", "https://gateway.example/openai/v1/chat/completions"],
      ["https://gateway.example/openai/v1/chat/completions", "https://gateway.example/openai/v1/chat/completions"],
    ])("defaults to a same-origin v1 request for %s", async (endpoint, expectedUrl) => {
      reply();
      await expect(callLive(azureEnv(endpoint), azureMember, "system", "user")).resolves.toBe("azure reply");
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, request] = fetchMock.mock.calls[0];
      expect(url).toBe(expectedUrl);
      expect(request.redirect).toBe("manual");
      expect(request.headers.Authorization).toBe("Bearer test-key");
      expect(request.headers).not.toHaveProperty("api-key");
      const payload = JSON.parse(request.body);
      expect(payload).toMatchObject({model:"deployment-name", max_completion_tokens:2048});
      expect(payload).not.toHaveProperty("temperature");
      expect(payload).not.toHaveProperty("max_tokens");
    });
    it("preserves a deliberately pinned dated legacy endpoint and its request contract", async () => {
      reply();
      await expect(callLive(azureEnv("https://resource.services.ai.azure.com/models", "2024-05-01-preview"), azureMember, "system", "user")).resolves.toBe("azure reply");
      const [url, request] = fetchMock.mock.calls[0];
      expect(url).toBe("https://resource.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview");
      expect(request.redirect).toBe("manual");
      expect(request.headers["api-key"]).toBe("test-key");
      expect(request.headers).not.toHaveProperty("Authorization");
      const payload = JSON.parse(request.body);
      expect(payload).toMatchObject({model:"deployment-name", max_tokens:2048, temperature:0});
      expect(payload).not.toHaveProperty("max_completion_tokens");
    });
    it.each([
      ["http://resource.openai.azure.com", undefined],
      ["https://user:password@resource.openai.azure.com", undefined],
      ["https://resource.openai.azure.com?key=value", undefined],
      ["https://resource.openai.azure.com#fragment", undefined],
      ["https://resource.openai.azure.com?", undefined],
      ["https://resource.openai.azure.com#", undefined],
      ["https://resource.openai.azure.com.evil.example", undefined],
      ["https://gateway.example", undefined],
      ["https://resource.openai.azure.com/unexpected", undefined],
      ["https://resource.openai.azure.com/openai/v1", "2024-05-01-preview"],
      ["https://resource.openai.azure.com", "invalid"],
    ])("rejects ambiguous or unsafe endpoint %s before fetch", async (endpoint, version) => {
      vi.stubGlobal("fetch", fetchMock);
      await expect(callLive(azureEnv(endpoint, version), azureMember, "system", "user")).rejects.toThrow(ReasonerError);
      expect(fetchMock).not.toHaveBeenCalled();
    });
    it.each(["@cf/test/model", "", " deployment-name "])("rejects a nondeployment model %s", async model => {
      vi.stubGlobal("fetch", fetchMock);
      await expect(callLive(azureEnv("https://resource.openai.azure.com"), {...azureMember, model}, "system", "user")).rejects.toThrow(/deployment name/);
      expect(fetchMock).not.toHaveBeenCalled();
    });
    it("rejects a redirect without replaying the key", async () => {
      fetchMock.mockResolvedValue(new Response("", { status: 302, headers: { Location: "https://other.example" } }));
      vi.stubGlobal("fetch", fetchMock);
      await expect(callLive(azureEnv("https://resource.openai.azure.com"), azureMember, "system", "user")).rejects.toThrow(/HTTP 302/);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
    });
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

  it("openai calls api.openai.com with the member's model", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ choices: [{ message: { content: "openai reply" } }] }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const oaMember: CouncilMember = { id: "m3", provider: "openai", model: "gpt-5" };
    const env: Env = { OPENAI_API_KEY: "k" } as Env;
    const text = await callLive(env, oaMember, "system", "user");
    expect(text).toBe("openai reply");
    expect(fetchMock).toHaveBeenCalledWith("https://api.openai.com/v1/chat/completions", expect.any(Object));
    const payload = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(payload).toMatchObject({model:"gpt-5", max_completion_tokens:2048});
    expect(payload).not.toHaveProperty("max_tokens");
    expect(payload).not.toHaveProperty("temperature");
  });

  it("throws ReasonerError when openai has no OPENAI_API_KEY", async () => {
    const oaMember: CouncilMember = { id: "m3", provider: "openai", model: "gpt-5" };
    await expect(callLive({} as Env, oaMember, "system", "user")).rejects.toThrow(/OPENAI_API_KEY/);
  });

  it("anthropic calls api.anthropic.com and extracts the text content block", async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ content: [{ type: "text", text: "claude reply" }] }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const anMember: CouncilMember = { id: "m4", provider: "anthropic", model: "claude-sonnet-5" };
    const env: Env = { ANTHROPIC_API_KEY: "k" } as Env;
    const text = await callLive(env, anMember, "system", "user");
    expect(text).toBe("claude reply");
    expect(fetchMock).toHaveBeenCalledWith("https://api.anthropic.com/v1/messages", expect.any(Object));
  });

  it("throws ReasonerError when anthropic has no ANTHROPIC_API_KEY", async () => {
    const anMember: CouncilMember = { id: "m4", provider: "anthropic", model: "claude-sonnet-5" };
    await expect(callLive({} as Env, anMember, "system", "user")).rejects.toThrow(/ANTHROPIC_API_KEY/);
  });

  it("throws ReasonerError when anthropic's response has no text content block", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ content: [{ type: "image" }] }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const anMember: CouncilMember = { id: "m4", provider: "anthropic", model: "claude-sonnet-5" };
    const env: Env = { ANTHROPIC_API_KEY: "k" } as Env;
    await expect(callLive(env, anMember, "system", "user")).rejects.toThrow(ReasonerError);
  });
});

/**
 * Which envelope Workers AI returns is a property of the model, not of the request — so a council
 * that mixes models mixes envelopes, and extraction has to handle every one of them.
 *
 * These three shapes are not hypothetical: each was captured from a real `/ai/run` call against the
 * live account on 2026-08-15, one per model in the Settings catalogue. Handling only `response`
 * meant `nemotron-3-120b-a12b` (both a default member and the default chairman) and
 * `gemma-4-26b-a4b-it` threw on every single call, which is why deliberations started 500ing the
 * moment the defaults moved off llama-3.1-8b.
 */
describe("callLive workers_ai envelopes", () => {
  const member: CouncilMember = { id: "m1", provider: "workers_ai", model: "@cf/test/model" };
  const envWith = (result: unknown): Env => ({ AI: { run: vi.fn().mockResolvedValue(result) } } as unknown as Env);

  it("reads the native Workers AI envelope — { response: string } (llama-3.1-8b, deepseek-r1)", async () => {
    expect(await callLive(envWith({ response: '{"answer":"yes"}' }), member, "system", "user")).toBe('{"answer":"yes"}');
  });

  it("reads the OpenAI envelope — choices[0].message.content, with no response key at all (nemotron-3, gemma-4, glm-4.7)", async () => {
    const result = { choices: [{ message: { role: "assistant", content: '{"answer":"yes"}' } }] };
    expect(await callLive(envWith(result), member, "system", "user")).toBe('{"answer":"yes"}');
  });

  it("prefers the raw content over an already-parsed response object when a model returns both (llama-3.3-70b, llama-4-scout, qwen3)", async () => {
    const result = {
      response: { answer: "yes", rationale: "because" },
      choices: [{ message: { content: '{"answer":"yes","rationale":"because"}' } }],
    };
    expect(await callLive(envWith(result), member, "system", "user")).toBe('{"answer":"yes","rationale":"because"}');
  });

  it("falls back to stringifying a parsed response object when there is no raw content", async () => {
    const text = await callLive(envWith({ response: { answer: "yes", rationale: "because" } }), member, "system", "user");
    expect(JSON.parse(text)).toEqual({ answer: "yes", rationale: "because" });
  });

  // A reasoning model puts its chain-of-thought in a sibling field. Only `content` is the answer:
  // concatenating them would hand every stage prose wrapped around its JSON.
  it("ignores a reasoning model's chain-of-thought and returns only the content", async () => {
    const result = { choices: [{ message: { content: '{"answer":"yes"}', reasoning: "Let me think about this..." } }] };
    expect(await callLive(envWith(result), member, "system", "user")).toBe('{"answer":"yes"}');
  });

  it("throws ReasonerError naming the model when neither envelope carries text", async () => {
    await expect(callLive(envWith({ usage: { total_tokens: 0 } }), member, "system", "user")).rejects.toThrow(
      /@cf\/test\/model/
    );
    // an empty string is no more usable than a missing key, and must not reach the JSON parse as ""
    await expect(callLive(envWith({ response: "   " }), member, "system", "user")).rejects.toThrow(ReasonerError);
  });

  it("throws ReasonerError when the AI binding itself rejects", async () => {
    const env = { AI: { run: vi.fn().mockRejectedValue(new Error("model not found")) } } as unknown as Env;
    await expect(callLive(env, member, "system", "user")).rejects.toThrow(ReasonerError);
  });
});
