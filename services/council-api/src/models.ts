/**
 * Every Cloudflare-hosted Workers AI text-generation model the Council can seat, taken from
 * Cloudflare's model catalogue (developers.cloudflare.com/workers-ai/models, checked 2026-12-24).
 * Deprecated models, LoRA bases, safety classifiers (llama-guard) and the voice model
 * (phonellm-mini) are left out: none of them can hold a conversation.
 *
 * This is the one list: Settings shows it, GET /council/models serves it, and callLive() reads the
 * per-model reasoning controls from it. Model ids are copied from the docs, never guessed: a wrong
 * id only fails at inference time.
 *
 * Reasoning controls matter more than the label. Most current models think before they answer, and
 * a "hi" in chat should not wait on a full chain of thought: that is how Nemotron hit the 60s
 * member timeout on 2026-10-17. Each model takes the knob its docs give it:
 *   - `effort`: the top-level `reasoning_effort` field, with the lowest level the model accepts.
 *   - `none`: no documented control, so nothing is sent.
 */
export type ReasoningControl =
  | { kind: "none" }
  | { kind: "effort"; chat: string; deliberate: string };

export interface HostedModel {
  id: string;
  label: string;
  note: string;
  /** Needs the Workers Paid plan (the account has it; recorded so Settings can say so). */
  paid?: boolean;
  reasoning: ReasoningControl;
}

/** Official retirements: https://developers.cloudflare.com/changelog/post/2026-11-05-planned-model-deprecations/
 * and https://developers.cloudflare.com/changelog/post/2026-05-08-planned-model-deprecations/.
 * Requests to the November models fail with HTTP 410 / 5028. Never silently substitute a saved
 * configuration: that changes the model identity, cost and council's composition. */
export const RETIRED_WORKERS_AI_MODELS = [
  "@cf/deepseek-ai/deepseek-r1-distill-qwen-32b",
  "@cf/nvidia/nemotron-3-120b-a12b",
  "@cf/deepseek-ai/deepseek-v4-pro-0813",
  "@cf/deepseek-ai/deepseek-v4-flash-0731",
  "@cf/qwen/qwq-32b",
  "@cf/qwen/qwen3-30b-a3b-fp8",
  "@cf/moonshotai/kimi-k2.6",
  "@cf/moonshotai/kimi-k2.7-code",
  "@cf/zai-org/glm-5.2",
  "@cf/zai-org/glm-5.3-flash",
  "@cf/meta-llama/llama-2-7b-chat-hf-lora",
  "@cf/google/gemma-2b-it-lora",
  "@cf/google/gemma-7b-it-lora",
  "@cf/meta/llama-3.1-8b-instruct-fp8",
  "@cf/meta/llama-3.2-1b-instruct",
  "@cf/meta/llama-3.2-3b-instruct",
  "@hf/meta-llama/meta-llama-3-8b-instruct",
  "@cf/meta/llama-3-8b-instruct",
  "@cf/meta/llama-3-8b-instruct-awq",
  "@cf/meta/llama-3.1-8b-instruct",
  "@cf/meta/llama-3.1-8b-instruct-awq",
  "@cf/meta/llama-3.1-70b-instruct",
  "@cf/meta/llama-2-7b-chat-int8",
  "@cf/meta/llama-2-7b-chat-fp16",
  "@cf/mistral/mistral-7b-instruct-v0.1",
  "@hf/mistral/mistral-7b-instruct-v0.2",
  "@hf/google/gemma-7b-it",
  "@cf/google/gemma-3-12b-it",
  "@hf/nousresearch/hermes-2-pro-mistral-7b",
  "@cf/microsoft/phi-2",
  "@cf/moonshotai/kimi-k2.5",
];

/** The exact 8B fast variant was absent from the live account's active catalogue and public
 * model page on 2026-12-24, but a bounded direct request still succeeded. Do not offer or set
 * it by default; warn about maintenance risk while preserving an existing deliberate choice. */
export const UNLISTED_WORKERS_AI_MODELS = ["@cf/meta/llama-3.1-8b-instruct-fast"];

const retiredModels = new Set(RETIRED_WORKERS_AI_MODELS);

/** Only applies to Workers AI. A BYOK model's identifier belongs to a different provider. */
export function retiredWorkersAiModelIds(members: readonly unknown[]): string[] {
  const ids = new Set<string>();
  for (const entry of members) {
    if (typeof entry !== "object" || entry === null) continue;
    const member = entry as { provider?: unknown; model?: unknown };
    if (member.provider === "workers_ai" && typeof member.model === "string" && retiredModels.has(member.model)) ids.add(member.model);
  }
  return [...ids];
}

export const WORKERS_AI_TEXT_MODELS: HostedModel[] = [
  { id: "@cf/deepseek-ai/deepseek-v4.1-flash-1214", label: "DeepSeek V4.1 Flash", note: "1M context, efficient frontier reasoning (Workers Paid or gateway credits).", paid: true, reasoning: { kind: "effort", chat: "none", deliberate: "low" } },
  { id: "@cf/zai-org/glm-5.3", label: "GLM 5.3", note: "Z.ai flagship for code and long agentic tasks (Workers Paid).", paid: true, reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/zai-org/glm-4.7-flash", label: "GLM 4.7 Flash", note: "131k context, inexpensive optional model.", reasoning: { kind: "none" } },
  { id: "@cf/openai/gpt-oss-120b", label: "gpt-oss 120B", note: "OpenAI open weights, general purpose with adjustable reasoning.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/openai/gpt-oss-20b", label: "gpt-oss 20B", note: "Smaller gpt-oss with low reasoning effort for fast chat fallback.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/qwen/qwen3.8-27b", label: "Qwen 3.8 27B", note: "262k context, vision, reasoning and function calling.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/google/gemma-4-26b-a4b-it", label: "Gemma 4 26B", note: "256k context, thinking mode, function calling.", reasoning: { kind: "none" } },
  { id: "@cf/meta/llama-4-scout-17b-16e-instruct", label: "Llama 4 Scout 17B", note: "Multimodal MoE, good breadth for long evidence.", reasoning: { kind: "none" } },
  { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", label: "Llama 3.3 70B", note: "Strong general-purpose answers at speed.", reasoning: { kind: "none" } },
  { id: "@cf/mistralai/mistral-small-3.1-24b-instruct", label: "Mistral Small 3.1 24B", note: "128k context, vision, function calling.", reasoning: { kind: "none" } },
  { id: "@cf/ibm-granite/granite-4.0-h-micro", label: "Granite 4.0 Micro", note: "IBM, very cheap, good at instruction following.", reasoning: { kind: "none" } },
  { id: "@cf/aisingapore/gemma-sea-lion-v4-27b-it", label: "SEA-LION v4 27B", note: "Tuned for Southeast Asian languages.", reasoning: { kind: "none" } },
];

/** Answers for a member whose own model failed in chat. Fast low-effort reasoning, no Workers Paid-only entitlement required. */
export const CHAT_FALLBACK_MODEL = "@cf/openai/gpt-oss-20b";

export function hostedModel(id: string): HostedModel | undefined {
  return WORKERS_AI_TEXT_MODELS.find((m) => m.id === id);
}

export type CallPurpose = "chat" | "deliberate" | "code";

/** The extra request fields that keep a model's thinking short for this purpose. */
export function reasoningParams(model: string, purpose: CallPurpose): Record<string, unknown> {
  const control = hostedModel(model)?.reasoning;
  if (!control || control.kind === "none") return {};
  return { reasoning_effort: purpose === "chat" ? control.chat : control.deliberate };
}

/**
 * Most catalogue models think before answering, and that thinking counts against max_tokens. The
 * old flat 2048 let a long chain of thought use the whole budget and return an empty answer, so
 * every Workers AI call gets room for both; a short answer still only costs what it generates.
 */
export const WORKERS_AI_MAX_TOKENS = 8192;

/** Basyrix Code asks for whole source files, so its replies need more room and more time than an answer. */
export const CODE_MAX_TOKENS = 16_384;
export const CODE_TIMEOUT_MS = 180_000;

