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

/** Defaults are distinct hosted models spanning five labs. Cloudflare retired three previous
 * default members and the chairman on 2026-11-20. Use tested current models with complementary
 * reasoning and evidence-handling strengths; the GLM member and DeepSeek chairman require the
 * existing Workers Paid entitlement. Existing saved choices are not rewritten; the API returns
 * a clear 422 before inference if they refer to retired Workers AI models. */
export const DEFAULT_MEMBERS: CouncilMember[] = [
  { id: "council-member-1", provider: "workers_ai", model: "@cf/zai-org/glm-5.3" },
  { id: "council-member-2", provider: "workers_ai", model: "@cf/openai/gpt-oss-120b" },
  { id: "council-member-3", provider: "workers_ai", model: "@cf/mistralai/mistral-small-3.1-24b-instruct" },
  { id: "council-member-4", provider: "workers_ai", model: "@cf/qwen/qwen3.8-27b" },
  { id: "council-member-5", provider: "workers_ai", model: "@cf/meta/llama-4-scout-17b-16e-instruct" },
];

export const DEFAULT_CHAIRMAN: CouncilMember = {
  id: "chairman",
  provider: "workers_ai",
  model: "@cf/deepseek-ai/deepseek-v4.1-flash-1214",
};
