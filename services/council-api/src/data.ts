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

/** A reasonable default council when the caller doesn't specify one — same model repeated is a stand-in until real multi-vendor credentials (e.g. OPENROUTER_API_KEY) are configured; the deliberation shape doesn't change either way. */
export const DEFAULT_MEMBERS: CouncilMember[] = [
  { id: "council-member-1", provider: "workers_ai", model: "@cf/meta/llama-3.1-8b-instruct-fast" },
  { id: "council-member-2", provider: "workers_ai", model: "@cf/meta/llama-3.1-8b-instruct-fast" },
  { id: "council-member-3", provider: "workers_ai", model: "@cf/meta/llama-3.1-8b-instruct-fast" },
];

export const DEFAULT_CHAIRMAN: CouncilMember = {
  id: "chairman",
  provider: "workers_ai",
  model: "@cf/meta/llama-3.1-8b-instruct-fast",
};
