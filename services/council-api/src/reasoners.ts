import type { Env } from "./env";
import { reasoningParams, CODE_MAX_TOKENS, CODE_TIMEOUT_MS, WORKERS_AI_MAX_TOKENS, type CallPurpose } from "./models";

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
 * Historical examples in this comment include retired models; use models.ts for current seat choices.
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

// Azure Foundry's versioned Model Inference API is deprecated. Keep an explicit
// legacy pin available, but use the supported OpenAI v1 chat contract by default.
function azureChatRequest(
  endpoint: string,
  key: string,
  apiVersion: string | undefined,
  model: string,
  maxTokens: number,
): { url: string; headers: Record<string, string>; tokenLimit: Record<string, number> } {
  if (!model.trim() || model !== model.trim() || model.trim().toLowerCase().startsWith("@cf/")) {
    throw new ReasonerError("azure_foundry requires an Azure model deployment name");
  }
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new ReasonerError("azure_foundry requires a valid HTTPS endpoint");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || endpoint.includes("?") || endpoint.includes("#")) {
    throw new ReasonerError("azure_foundry requires HTTPS without URL credentials, query or fragment");
  }
  const path = url.pathname.replace(/\/+$/, "");
  const version = apiVersion?.trim() || "v1";
  if (version === "v1") {
    const knownAzureHost = /^[a-z0-9][a-z0-9-]*\.(?:services\.ai|openai)\.azure\.com$/i.test(url.hostname);
    if (path === "/openai/v1" || path === "/openai/v1/chat/completions" ||
        (knownAzureHost && ["", "/models", "/models/chat/completions"].includes(path))) {
      url.pathname = "/openai/v1/chat/completions";
    } else {
      throw new ReasonerError("azure_foundry needs an explicit /openai/v1 endpoint or an explicit legacy API version");
    }
    return { url: url.toString(), headers: { Authorization: `Bearer ${key}` }, tokenLimit: { max_completion_tokens: maxTokens } };
  }
  if (!/^\d{4}-\d{2}-\d{2}(?:-preview)?$/.test(version) || path.includes("/openai/")) {
    throw new ReasonerError("azure_foundry legacy API version or endpoint is invalid");
  }
  url.pathname = path.endsWith("/models/chat/completions") ? path
    : path.endsWith("/models") ? `${path}/chat/completions`
    : `${path}/models/chat/completions`;
  url.searchParams.set("api-version", version);
  return { url: url.toString(), headers: { "api-key": key }, tokenLimit: { max_tokens: maxTokens, temperature: 0 } };
}

async function chatCompletions(
  url: string,
  headers: Record<string, string>,
  body: Record<string, unknown>,
  label: string
): Promise<string> {
  const response = await fetch(url, {
    method: "POST",
    // Workers have no redirect: "error" (it throws). With "manual" a redirect fails the ok check.
    redirect: "manual",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new ReasonerError(`${label} failed: HTTP ${response.status}`);
  }
  const payload = await response.json<any>();
  const content = payload.choices?.[0]?.message?.content;
  if (typeof content !== "string") {
    throw new ReasonerError(`${label} returned an unexpected response shape`);
  }
  return content;
}

export const DEFAULT_MEMBER_TIMEOUT_MS = 60_000;

/** Per-call ceiling for one member, overridable per deployment. Invalid or absent values fall back to the default rather than disabling the bound. */
export function memberTimeoutMs(env: Env): number {
  const configured = Number(env.COUNCIL_MEMBER_TIMEOUT_MS);
  return Number.isFinite(configured) && configured > 0 ? configured : DEFAULT_MEMBER_TIMEOUT_MS;
}

/**
 * Bounds one member call.
 *
 * Nothing upstream imposes a deadline: `env.AI.run` and the provider `fetch`es all wait
 * indefinitely. That is not hypothetical — `@cf/google/gemma-4-26b-a4b-it`, one of the three
 * default members, answers in about a second most of the time and then intermittently hangs; it
 * was still open at 180s when checked against the live account on 2026-08-15, on the same prompt
 * that had just succeeded twice.
 *
 * Unbounded, that one member decides how long everything else takes. Chat gathers replies with
 * `Promise.all`, so a single hung member holds the whole turn — the human sees a request that
 * never lands rather than two good replies and one failure. runCouncil is worse: four stages, each
 * awaiting members, so one hang stalls a deliberation that has already spent real calls.
 *
 * A timed-out member now fails like any other failing member, and the surrounding degradation
 * handles it. The bound is per call, not per deliberation, since each stage's cost is its own.
 *
 * The losing promise is abandoned, not cancelled — `env.AI.run` takes no AbortSignal, so the
 * upstream request keeps running until the platform reclaims it. This frees the caller, which is
 * what the stall needed; it does not stop the spend already committed to that call.
 */
async function withTimeout<T>(operation: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new ReasonerError(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    // Without this the pending timer keeps the isolate's event loop alive past a fast success.
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Calls a council member's live provider and returns its raw text response — parsing/validating the response shape (answer, ranking, synthesis) is the caller's job, since it differs per deliberation stage. */
export async function callLive(
  env: Env,
  member: CouncilMember,
  systemPrompt: string,
  userPrompt: string,
  purpose: CallPurpose = "deliberate"
): Promise<string> {
  return withTimeout(
    callProvider(env, member, systemPrompt, userPrompt, purpose),
    purpose === "code" ? Math.max(CODE_TIMEOUT_MS, memberTimeoutMs(env)) : memberTimeoutMs(env),
    `${member.provider} call to ${member.model}`
  );
}

async function callProvider(
  env: Env,
  member: CouncilMember,
  systemPrompt: string,
  userPrompt: string,
  purpose: CallPurpose
): Promise<string> {
  const messages = [
    { role: "system", content: systemPrompt },
    { role: "user", content: userPrompt },
  ];

  const maxTokens = purpose === "code" ? CODE_MAX_TOKENS : 2048;

  if (member.provider === "workers_ai") {
    if (!env.AI) throw new ReasonerError("workers_ai provider needs the AI binding");
    let result: unknown;
    try {
      // Reasoning knobs come from models.ts: chat turns thinking down or off, deliberation keeps it low.
      const reasoning = reasoningParams(member.model, purpose);
      // The reasoning-controlled models use provider sampling defaults. A fixed temperature is
      // not part of their verified reasoning contract; retain deterministic sampling for other models.
      const sampling = "reasoning_effort" in reasoning ? {} : { temperature: 0 };
      const body = { messages, max_tokens: purpose === "code" ? CODE_MAX_TOKENS : WORKERS_AI_MAX_TOKENS, ...sampling, ...reasoning };
      result = await env.AI.run(member.model as any, body as any);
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
      { model: member.model, max_tokens: maxTokens, temperature: 0, messages },
      `self_hosted call to ${member.model}`
    );
  }

  if (member.provider === "azure_foundry") {
    if (!env.AZURE_FOUNDRY_ENDPOINT || !env.AZURE_FOUNDRY_API_KEY) {
      throw new ReasonerError("azure_foundry provider needs AZURE_FOUNDRY_ENDPOINT and AZURE_FOUNDRY_API_KEY");
    }
    const request = azureChatRequest(env.AZURE_FOUNDRY_ENDPOINT, env.AZURE_FOUNDRY_API_KEY,
      env.AZURE_FOUNDRY_API_VERSION, member.model, maxTokens);
    return chatCompletions(
      request.url,
      request.headers,
      { model: member.model, ...request.tokenLimit, messages },
      `azure_foundry call to ${member.model}`
    );
  }

  if (member.provider === "openai") {
    if (!env.OPENAI_API_KEY) throw new ReasonerError("openai provider needs OPENAI_API_KEY");
    return chatCompletions(
      "https://api.openai.com/v1/chat/completions",
      { Authorization: `Bearer ${env.OPENAI_API_KEY}` },
      // OpenAI deprecates max_tokens; o-series/current reasoning models may reject it and
      // custom temperature. Keep the same bounded budget including reasoning tokens.
      { model: member.model, max_completion_tokens: maxTokens, messages },
      `openai call to ${member.model}`
    );
  }

  if (member.provider === "anthropic") {
    if (!env.ANTHROPIC_API_KEY) throw new ReasonerError("anthropic provider needs ANTHROPIC_API_KEY");
    const response = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      redirect: "manual",
      headers: {
        "content-type": "application/json",
        "x-api-key": env.ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: member.model,
        max_tokens: maxTokens,
        system: systemPrompt,
        messages: [{ role: "user", content: userPrompt }],
      }),
    });
    if (!response.ok) {
      throw new ReasonerError(`anthropic call to ${member.model} failed: HTTP ${response.status}`);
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
    { model: member.model, max_tokens: maxTokens, temperature: 0, messages },
    `openrouter call to ${member.model}`
  );
}
