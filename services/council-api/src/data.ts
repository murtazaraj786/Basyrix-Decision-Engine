import type { Policy } from "./policy";
import type { CouncilMember } from "./reasoners";

export const POLICIES: Record<string, Policy> = {
  "governance.council.auto_publish_v1": {
    id: "governance.council.auto_publish_v1",
    version: "1.0",
    description:
      "Authorizes treating a council's synthesized answer as auto-approved only when the council's own peer rankings agreed on a top response AND an independent verification pass found no issues. Below either threshold, the synthesis is still produced and audited, but is not authorized to trigger any downstream action automatically.",
    conditions: [
      { field: "consensus_score", operator: "gte", value: 0.7 },
      { field: "verification_score", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    owner: "Head of Governance",
    review_cycle: "quarterly",
  },
};

/**
 * The council used when a caller sends no `members` of its own.
 *
 * Three *different* models, not three copies of one. consensus_score is computed from how much the
 * members agree, so a council of identical models mostly agrees with itself and reports a high
 * score that reflects nothing -- the number only means something across genuinely different
 * judgement.
 *
 * These were all three llama-3.1-8b-instruct-fast, which is fast and cheap and the weakest of the
 * available models at holding a strict JSON contract. Every member has to return parseable JSON at
 * four separate stages and anything else is discarded as malformed, so that default made
 * deliberations fragile: on 2026-08-11 a prompt that nudged the models slightly produced no usable
 * member response at all. Instruction-following matters more here than raw capability, which is
 * why Nemotron 3 Super leads -- Cloudflare positions it specifically for many collaborating agents.
 *
 * Two of these three (Nemotron 3 and Gemma 4, plus the chairman below) answer in Workers AI's
 * OpenAI-shaped envelope and carry no `response` key, which `reasoners.ts` could not read until
 * 2026-08-15 -- so this default shipped on 2026-08-11 and 500'd every deliberation until then.
 * Anything added here should be checked against `extractWorkersAiText`'s envelope handling, not
 * just against the model id being real: every id in the Settings catalogue resolves, and that was
 * never what was broken.
 *
 * 2026-10-17: moved to five current models from five different labs (DeepSeek, OpenAI, Moonshot,
 * Qwen, NVIDIA) after the catalogue refresh, with DeepSeek V4 Pro as chairman. Gemma 4 and Llama
 * 3.3 left the default panel: Gemma 4 hangs intermittently and Llama 3.3 is a generation behind.
 * Both stay selectable in Settings with every other hosted model (models.ts). The account is on
 * Workers Paid, which DeepSeek V4 and Kimi K2.6 require.
 */
export const DEFAULT_MEMBERS: CouncilMember[] = [
  { id: "council-member-1", provider: "workers_ai", model: "@cf/deepseek-ai/deepseek-v4-flash-0731" },
  { id: "council-member-2", provider: "workers_ai", model: "@cf/openai/gpt-oss-120b" },
  { id: "council-member-3", provider: "workers_ai", model: "@cf/moonshotai/kimi-k2.6" },
  { id: "council-member-4", provider: "workers_ai", model: "@cf/qwen/qwen3.8-27b" },
  { id: "council-member-5", provider: "workers_ai", model: "@cf/nvidia/nemotron-3-120b-a12b" },
];

export const DEFAULT_CHAIRMAN: CouncilMember = {
  id: "chairman",
  provider: "workers_ai",
  model: "@cf/deepseek-ai/deepseek-v4-pro-0813",
};
