import type { Env } from "./env";

export type Provider = "workers_ai" | "self_hosted" | "azure_foundry" | "openrouter" | "anthropic" | "openai";

export interface CouncilMember {
  id: string;
  provider: Provider;
  model: string;
  system_prompt?: string;
}

export class ReasonerError extends Error {}

export function providerConfigured(env: Env, provider: Provider): boolean {
  if (provider === "workers_ai") return env.AI !== undefined;
  if (provider === "self_hosted") return Boolean(env.BASYRIX_LLM_BASE_URL);
  if (provider === "azure_foundry") return Boolean(env.AZURE_FOUNDRY_ENDPOINT && env.AZURE_FOUNDRY_API_KEY);
  if (provider === "openrouter") return Boolean(env.OPENROUTER_API_KEY);
  if (provider === "anthropic") return Boolean(env.ANTHROPIC_API_KEY);
  if (provider === "openai") return Boolean(env.OPENAI_API_KEY);
  return false;
}

/** "auto" picks live reasoning when the resolved provider is configured, otherwise falls back to the deterministic mock reasoner -- lets deliberations run in dev/CI without credentials. */
export function resolveMode(env: Env, provider: Provider): "live" | "mock" {
  const requested = env.BASYRIX_REASONER_MODE ?? "auto";
  return requested === "auto" ? (providerConfigured(env, provider) ? "live" : "mock") : requested;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Workers AI hands back generated text in one of two envelopes, and which one you get depends on
 * the model — not on anything the caller sends:
 *
 *   - the native Workers AI envelope, `{ response: "..." }`, from the older models
 *     (`llama-3.1-8b-instruct-fp8`, `deepseek-r1-distill-qwen-32b`);
 *   - the OpenAI chat-completion envelope, `{ choices: [{ message: { content } }] }`, from the
 *     newer ones (`nemotron-3-120b-a12b`, `gemma-4-26b-a4b-it`, `glm-4.7-flash`, `kimi-k2.6`,
 *     `gpt-oss-*`), which carry **no** `response` key at all;
 *   - and a hybrid, both keys populated, from `llama-3.3-70b-instruct-fp8-fast`,
 *     `llama-4-scout-17b-16e-instruct` and `qwen3-30b-a3b-fp8` — `response` holding the already
 *     parsed object rather than the raw string.
 *
 * Reading only `response` is why the council broke the moment its defaults moved to newer models:
 * two of the three members and the chairman all returned choices-only, so extraction threw before
 * any of this file's callers could see a single token. Verified against the live account on
 * 2026-08-15, one `/ai/run` call per model in the Settings catalogue.
 *
 * A reasoning model's chain-of-thought arrives in a sibling `message.reasoning` field and is
 * deliberately not read: `content` alone is the answer, and concatenating the two would break the
 * strict-JSON contract every deliberation stage requires.
 */
function extractWorkersAiText(result: unknown, model: string): string {
  if (isRecord(result)) {
    const response = (result as any).response;
    if (typeof response === "string" && response.trim()) return response;
    const content = (result as any).choices?.[0]?.message?.content;
    if (typeof content === "string" && content.trim()) return content;
    if (isRecord(response)) return JSON.stringify(response);
  }
  throw new ReasonerError(`workers_ai returned no text from ${model}`);
}

async function chatCompletions(
  url: string,
  headers: Record<string, string>,
  body: Record<string, unknown>,
  label: string
): Promise<string> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new ReasonerError(`${label} failed: HTTP ${response.status} ${(await response.text()).slice(0, 200)}`);
  }
  const payload = await response.json<any>();
  const content = payload.choices?.[0]?.message?.content;
  if (typeof content !== "string") {
    throw new ReasonerError(`${label} returned an unexpected response shape`);
  }
  return content;
}

/** Calls a council member's live provider and returns its raw text response — parsing/validating the response shape (answer, ranking, synthesis) is the caller's job, since it differs per deliberation stage. */
export async function callLive(env: Env, member: CouncilMember, systemPrompt: string, userPrompt: string): Promise<string> {
  const messages = [
    { role: "system", content: systemPrompt },
    { role: "user", content: userPrompt },
  ];

  if (member.provider === "workers_ai") {
    if (!env.AI) throw new ReasonerError("workers_ai provider needs the AI binding");
    let result: unknown;
    try {
      result = await env.AI.run(member.model as any, { messages, max_tokens: 2048, temperature: 0 } as any);
    } catch (error) {
      throw new ReasonerError(`workers_ai call to ${member.model} failed: ${error}`);
    }
    return extractWorkersAiText(result, member.model);
  }

  if (member.provider === "self_hosted") {
    if (!env.BASYRIX_LLM_BASE_URL) throw new ReasonerError("self_hosted provider needs BASYRIX_LLM_BASE_URL");
    const headers: Record<string, string> = {};
    if (env.BASYRIX_LLM_API_KEY) headers.Authorization = `Bearer ${env.BASYRIX_LLM_API_KEY}`;
    return chatCompletions(
      `${env.BASYRIX_LLM_BASE_URL.replace(/\/$/, "")}/chat/completions`,
      headers,
      { model: member.model, max_tokens: 2048, temperature: 0, messages },
      `self_hosted call to ${member.model}`
    );
  }

  if (member.provider === "azure_foundry") {
    if (!env.AZURE_FOUNDRY_ENDPOINT || !env.AZURE_FOUNDRY_API_KEY) {
      throw new ReasonerError("azure_foundry provider needs AZURE_FOUNDRY_ENDPOINT and AZURE_FOUNDRY_API_KEY");
    }
    const apiVersion = env.AZURE_FOUNDRY_API_VERSION ?? "2024-05-01-preview";
    return chatCompletions(
      `${env.AZURE_FOUNDRY_ENDPOINT.replace(/\/$/, "")}/models/chat/completions?api-version=${apiVersion}`,
      { "api-key": env.AZURE_FOUNDRY_API_KEY },
      { model: member.model, max_tokens: 2048, temperature: 0, messages },
      `azure_foundry call to ${member.model}`
    );
  }

  if (member.provider === "openai") {
    if (!env.OPENAI_API_KEY) throw new ReasonerError("openai provider needs OPENAI_API_KEY");
    return chatCompletions(
      "https://api.openai.com/v1/chat/completions",
      { Authorization: `Bearer ${env.OPENAI_API_KEY}` },
      { model: member.model, max_tokens: 2048, temperature: 0, messages },
      `openai call to ${member.model}`
    );
  }

  if (member.provider === "anthropic") {
    if (!env.ANTHROPIC_API_KEY) throw new ReasonerError("anthropic provider needs ANTHROPIC_API_KEY");
    const response = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": env.ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: member.model,
        max_tokens: 2048,
        system: systemPrompt,
        messages: [{ role: "user", content: userPrompt }],
      }),
    });
    if (!response.ok) {
      throw new ReasonerError(`anthropic call to ${member.model} failed: HTTP ${response.status} ${(await response.text()).slice(0, 200)}`);
    }
    const payload = await response.json<any>();
    const block = Array.isArray(payload.content) ? payload.content.find((b: any) => b?.type === "text") : undefined;
    if (typeof block?.text !== "string") {
      throw new ReasonerError(`anthropic returned an unexpected response shape from ${member.model}`);
    }
    return block.text;
  }

  // openrouter -- lets one council mix models across vendors (OpenAI, Anthropic, Google, ...) behind a single
  // API key, for whichever model isn't worth a dedicated native integration.
  if (!env.OPENROUTER_API_KEY) throw new ReasonerError("openrouter provider needs OPENROUTER_API_KEY");
  return chatCompletions(
    "https://openrouter.ai/api/v1/chat/completions",
    { Authorization: `Bearer ${env.OPENROUTER_API_KEY}` },
    { model: member.model, max_tokens: 2048, temperature: 0, messages },
    `openrouter call to ${member.model}`
  );
}
