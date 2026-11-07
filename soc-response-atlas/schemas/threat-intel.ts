import { z } from "zod";

// A threat report: blog post / advisory distilled into structured intel.
// IOC detections are generated only from reports with reviewed: true.

export const IOC_TYPES = ["ip", "domain", "sha256", "sha1", "md5", "url", "email"] as const;

export const iocSchema = z.object({
  type: z.enum(IOC_TYPES),
  value: z.string().min(1),
  context: z.string().optional(),
  confidence: z.enum(["low", "medium", "high"]).default("medium"),
  technique_id: z.string().regex(/^T\d{4}$/).optional(),
  valid_until: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
}).strict();

export const ttpSchema = z.object({
  technique_id: z.string().regex(/^T\d{4}$/),
  sub_technique_id: z.string().regex(/^T\d{4}\.\d{3}$/).optional(),
  behaviour: z.string().min(10),   // what the report says the actor did
  evidence: z.string().optional(), // short quote / section of the post
}).strict();

export const threatReportSchema = z.object({
  id: z.string().regex(/^[A-Z0-9-]+$/),
  title: z.string(),
  url: z.string().optional(),
  published: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  actor: z.string().optional(),
  tlp: z.enum(["CLEAR", "GREEN", "AMBER", "RED"]).default("AMBER"),
  reviewed: z.boolean().default(false),
  sample: z.boolean().default(false),
  summary: z.string(),
  iocs: z.array(iocSchema).default([]),
  ttps: z.array(ttpSchema).default([]),
}).strict();

export type ThreatReport = z.infer<typeof threatReportSchema>;
export type Ioc = z.infer<typeof iocSchema>;
