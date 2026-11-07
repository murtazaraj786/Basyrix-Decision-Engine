import { z } from "zod";

// Detection Spec: the SIEM-neutral intermediate representation (IR).
// Authors write this; backends compile it. Fields are canonical names from
// content/logsources.yaml, never SIEM column names.

export const OPS = [
  "eq", "ne", "in", "contains", "startswith", "endswith",
  "regex", "exists", "gt", "gte", "lt", "lte",
] as const;
export type Op = (typeof OPS)[number];

const scalar = z.union([z.string(), z.number(), z.boolean()]);
export type Scalar = z.infer<typeof scalar>;

export interface Predicate { field: string; op: Op; value?: Scalar | Scalar[] }
export type Condition =
  | Predicate
  | { all: Condition[] }
  | { any: Condition[] }
  | { not: Condition };

const predicate = z.object({
  field: z.string(),
  op: z.enum(OPS),
  value: z.union([scalar, z.array(scalar).min(1)]).optional(),
}).strict();

export const conditionSchema: z.ZodType<Condition> = z.lazy(() =>
  z.union([
    predicate,
    z.object({ all: z.array(conditionSchema).min(1) }).strict(),
    z.object({ any: z.array(conditionSchema).min(1) }).strict(),
    z.object({ not: conditionSchema }).strict(),
  ]),
);

const duration = z.string().regex(/^\d+[mhd]$/, "duration like 15m, 1h, 2d");

const matchLogic = z.object({
  kind: z.literal("match"),
  where: conditionSchema,
}).strict();

const thresholdLogic = z.object({
  kind: z.literal("threshold"),
  where: conditionSchema,
  group_by: z.array(z.string()).min(1),
  measure: z.object({
    fn: z.enum(["count", "distinct_count"]),
    field: z.string().optional(),
  }).strict(),
  op: z.enum(["gt", "gte"]),
  value: z.number().int().positive(),
  window: duration,
}).strict();

export const ENTITY_TYPES = ["account", "ip", "host"] as const;

export const detectionSpecSchema = z.object({
  id: z.string().regex(/^ATL-[A-Z0-9-]+$/),
  title: z.string().min(5),
  description: z.string().min(10),
  technique_id: z.string().regex(/^T\d{4}$/),
  sub_techniques: z.array(z.string().regex(/^T\d{4}\.\d{3}$/)).default([]),
  tactics: z.array(z.string()).optional(), // subset of the Atlas pack's tactics
  severity: z.enum(["informational", "low", "medium", "high"]),
  status: z.enum(["experimental", "test", "stable"]).default("experimental"),
  source: z.string(),
  schedule: z.object({ run_every: duration }).strict(),
  logic: z.discriminatedUnion("kind", [matchLogic, thresholdLogic]),
  entities: z.array(z.object({
    type: z.enum(ENTITY_TYPES),
    field: z.string(),
  }).strict()).min(1),
  false_positives: z.array(z.string()).default([]),
  references: z.array(z.string()).default([]),
  tests: z.array(z.object({
    name: z.string(),
    expect: z.enum(["fire", "suppress"]),
    // flat dotted-key events; `t` is seconds offset (threshold rules)
    events: z.array(z.record(z.string(), z.unknown())).min(1),
  }).strict()).default([]),
  provenance: z.object({
    kind: z.enum(["authored", "ioc-generated"]),
    report_id: z.string().optional(),
  }).strict().default({ kind: "authored" }),
}).strict();

export type DetectionSpec = z.infer<typeof detectionSpecSchema>;
