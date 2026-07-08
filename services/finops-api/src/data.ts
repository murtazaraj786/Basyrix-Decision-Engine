import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

// Empty scaffold: no FinOps policy, control, or workflow content has been
// defined anywhere in the Basyrix platform yet. The compiler/gate/audit
// machinery in engine.ts is fully functional against this engine's own D1
// database (basyrix-finops-audit) as soon as real content is added here.
export const POLICIES: Record<string, Policy> = {};
export const CONTROLS: Record<string, Control> = {};
export const WORKFLOW_DOCUMENTS: WorkflowDocument[] = [];

export const DEFAULT_SYSTEM_PROMPT =
  "You are the reasoning layer of the Basyrix Decision Engine. You assess events and produce a structured decision with a confidence score and a rationale. You do not authorize actions — a deterministic policy gate downstream decides that. Be precise, state only what the evidence supports, and never omit the rationale.";

export const REASONERS: Record<string, ReasonerConfig> = {};
