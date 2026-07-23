import { z } from "zod";

const d3fendMappingSchema = z.object({
  id: z.string(),
  name: z.string(),
  relationship: z.string(),
  practical_action: z.string(),
  tooling: z.array(z.string()),
});

const responseActionSchema = z.object({
  name: z.string(),
  category: z.string(),
  risk: z.enum(["Low", "Medium", "High"]),
  automation_safe: z.boolean(),
  approval_required: z.boolean(),
  tool: z.string(),
  notes: z.string().optional(),
});

const querySchema = z.object({
  name: z.string(),
  description: z.string(),
  query: z.string(),
});

export const recommendationPackSchema = z.object({
  technique_id: z.string().regex(/^T\d{4}(\.\d{3})?$/),
  name: z.string(),
  priority: z.enum(["low", "medium", "high"]),
  status: z.enum(["draft", "complete"]),
  version: z.string(),
  last_reviewed: z.string(),
  generated_by: z.string(),
  tactics: z.array(z.string()).min(1),
  platforms: z.array(z.string()).min(1),
  summary: z.string(),
  soc_recommendation: z.string(),
  d3fend_mappings: z.array(d3fendMappingSchema).min(1),
  investigation_steps: z.object({
    microsoft: z.array(z.string()),
    generic: z.array(z.string()),
  }),
  evidence_to_collect: z.array(z.string()).min(1),
  response_actions: z.array(responseActionSchema).min(1),
  queries: z.object({
    kql: z.array(querySchema).default([]),
    spl: z.array(querySchema).default([]),
    esql: z.array(querySchema).default([]),
  }),
  automation: z.object({
    safe: z.array(z.string()),
    approval_required: z.array(z.string()),
  }),
  escalation_criteria: z.array(z.string()).min(1),
  false_positive_considerations: z.array(z.string()).min(1),
  confluence: z.object({
    title: z.string(),
    labels: z.array(z.string()),
    sections: z.array(z.string()),
  }),
});

export type RecommendationPack = z.infer<typeof recommendationPackSchema>;
