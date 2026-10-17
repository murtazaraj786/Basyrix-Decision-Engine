/**
 * Every Cloudflare-hosted Workers AI text-generation model the Council can seat, taken from
 * Cloudflare's model catalogue (developers.cloudflare.com/workers-ai/models, checked 2026-10-17).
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
 *   - `nemotron`: Nemotron ignores `reasoning_effort` and uses `chat_template_kwargs`
 *     (`enable_thinking`, `low_effort`) instead.
 *   - `none`: no documented control, so nothing is sent.
 */
export type ReasoningControl =
  | { kind: "none" }
  | { kind: "nemotron" }
  | { kind: "effort"; chat: string; deliberate: string };

export interface HostedModel {
  id: string;
  label: string;
  note: string;
  /** Needs the Workers Paid plan (the account has it; recorded so Settings can say so). */
  paid?: boolean;
  reasoning: ReasoningControl;
}

export const WORKERS_AI_TEXT_MODELS: HostedModel[] = [
  { id: "@cf/deepseek-ai/deepseek-v4-pro-0813", label: "DeepSeek V4 Pro", note: "1M context, the strongest reasoner on Workers AI. Good chairman.", paid: true, reasoning: { kind: "effort", chat: "none", deliberate: "low" } },
  { id: "@cf/deepseek-ai/deepseek-v4-flash-0731", label: "DeepSeek V4 Flash", note: "1M context, fast and cheap for its strength.", paid: true, reasoning: { kind: "effort", chat: "none", deliberate: "low" } },
  { id: "@cf/zai-org/glm-5.3", label: "GLM 5.3", note: "Z.ai flagship, strongest open model for code and long agentic tasks.", paid: true, reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/zai-org/glm-5.3-flash", label: "GLM 5.3 Flash", note: "1M context, multimodal, a tenth of GLM 5.3's price.", paid: true, reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/zai-org/glm-5.2", label: "GLM 5.2", note: "Previous Z.ai flagship, 262k context.", paid: true, reasoning: { kind: "none" } },
  { id: "@cf/zai-org/glm-4.7-flash", label: "GLM 4.7 Flash", note: "131k context, fast and inexpensive. The chat fallback.", reasoning: { kind: "none" } },
  { id: "@cf/moonshotai/kimi-k2.6", label: "Kimi K2.6", note: "1T MoE, 262k context, strong tool use and agentic work.", paid: true, reasoning: { kind: "effort", chat: "none", deliberate: "none" } },
  { id: "@cf/moonshotai/kimi-k2.7-code", label: "Kimi K2.7 Code", note: "Code-tuned Kimi; reasoning is always on, so it is slower in chat.", paid: true, reasoning: { kind: "none" } },
  { id: "@cf/openai/gpt-oss-120b", label: "gpt-oss 120B", note: "OpenAI open weights, general purpose with adjustable reasoning.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/openai/gpt-oss-20b", label: "gpt-oss 20B", note: "Smaller gpt-oss for low latency.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/qwen/qwen3.8-27b", label: "Qwen 3.8 27B", note: "262k context, vision, reasoning and function calling.", reasoning: { kind: "effort", chat: "low", deliberate: "low" } },
  { id: "@cf/qwen/qwen3-30b-a3b-fp8", label: "Qwen3 30B A3B", note: "Small active size, solid structured output.", reasoning: { kind: "none" } },
  { id: "@cf/qwen/qwq-32b", label: "QwQ 32B", note: "Qwen reasoning model; thinks at length, so slow in chat.", reasoning: { kind: "none" } },
  { id: "@cf/nvidia/nemotron-3-120b-a12b", label: "Nemotron 3 Super", note: "Built for many collaborating agents; strong instruction following.", reasoning: { kind: "nemotron" } },
  { id: "@cf/google/gemma-4-26b-a4b-it", label: "Gemma 4 26B", note: "256k context, thinking mode, function calling.", reasoning: { kind: "none" } },
  { id: "@cf/meta/llama-4-scout-17b-16e-instruct", label: "Llama 4 Scout 17B", note: "Multimodal MoE, good breadth for long evidence.", reasoning: { kind: "none" } },
  { id: "@cf/meta/llama-3.3-70b-instruct-fp8-fast", label: "Llama 3.3 70B", note: "Strong general-purpose answers at speed.", reasoning: { kind: "none" } },
  { id: "@cf/meta/llama-3.1-8b-instruct-fast", label: "Llama 3.1 8B Fast", note: "Cheapest and quickest, weakest at holding a JSON contract.", reasoning: { kind: "none" } },
  { id: "@cf/mistralai/mistral-small-3.1-24b-instruct", label: "Mistral Small 3.1 24B", note: "128k context, vision, function calling.", reasoning: { kind: "none" } },
  { id: "@cf/ibm-granite/granite-4.0-h-micro", label: "Granite 4.0 Micro", note: "IBM, very cheap, good at instruction following.", reasoning: { kind: "none" } },
  { id: "@cf/aisingapore/gemma-sea-lion-v4-27b-it", label: "SEA-LION v4 27B", note: "Tuned for Southeast Asian languages.", reasoning: { kind: "none" } },
  { id: "@cf/deepseek-ai/deepseek-r1-distill-qwen-32b", label: "DeepSeek R1 Distill 32B", note: "Reasoning-tuned; a useful dissenting voice, slow in chat.", reasoning: { kind: "none" } },
];

/** Answers for a member whose own model failed in chat. Fast, on the free tier, and not a reasoning-first model. */
export const CHAT_FALLBACK_MODEL = "@cf/zai-org/glm-4.7-flash";

export function hostedModel(id: string): HostedModel | undefined {
  return WORKERS_AI_TEXT_MODELS.find((m) => m.id === id);
}

export type CallPurpose = "chat" | "deliberate";

/** The extra request fields that keep a model's thinking short for this purpose. */
export function reasoningParams(model: string, purpose: CallPurpose): Record<string, unknown> {
  const control = hostedModel(model)?.reasoning;
  if (!control || control.kind === "none") return {};
  if (control.kind === "nemotron") {
    return purpose === "chat"
      ? { chat_template_kwargs: { enable_thinking: false } }
      : { chat_template_kwargs: { enable_thinking: true, low_effort: true } };
  }
  return { reasoning_effort: purpose === "chat" ? control.chat : control.deliberate };
}

/**
 * Most catalogue models think before answering, and that thinking counts against max_tokens. The
 * old flat 2048 let a long chain of thought use the whole budget and return an empty answer, so
 * every Workers AI call gets room for both; a short answer still only costs what it generates.
 */
export const WORKERS_AI_MAX_TOKENS = 8192;
