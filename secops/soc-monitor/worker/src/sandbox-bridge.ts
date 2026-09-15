/**
 * Bridge to secops/sandbox/worker (sandbox-api) for the dashboard's Sandbox tab.
 *
 * The tab was built against the FastAPI backend's /integrations/sandbox/* contract (see
 * ../frontend/src/App.tsx: BackendSandboxStatus / BackendSandboxJob / BackendSandboxSubmitResult).
 * Rather than change the frontend, this maps that contract onto sandbox-api's own API: a "sandbox
 * job" here is a sandbox-api submission, analysed immediately on submit.
 *
 * Transport follows council-client.ts: a service binding (SANDBOX_API) is preferred -- Worker to
 * Worker over Cloudflare's internal network -- with SANDBOX_API_URL as the public-fetch fallback
 * for environments that haven't been re-provisioned with the binding. The caller's own credential
 * headers are forwarded so sandbox-api sees the same identity and tenant.
 */
import { FORWARDED_AUTH_HEADERS } from "./council-client";
import type { Env } from "./env";

export interface SandboxStatusResponse {
  configured: boolean;
  provider: string;
  base_url: string | null;
  healthy: boolean;
  detail: string | null;
}

export interface SandboxJobView {
  sandbox_job_id: string;
  customer_id: string;
  submitted_by: string;
  submitted_at: string | null;
  artefact_type: string;
  artefact_name: string | null;
  url: string | null;
  source_case_id: string | null;
  status: string;
  verdict: string | null;
  risk_score: number | null;
  environment_profile: string | null;
  network_profile: string | null;
  report_url: string | null;
}

/** The subset of sandbox-api's SubmissionRecord this bridge reads. */
export interface SandboxSubmission {
  id: string;
  tenant_id: string;
  sampleName: string;
  source: string;
  artifact_type: string;
  url: string;
  fileName: string | null;
  source_case_id?: string | null;
  status: string;
  selected_engine: string | null;
  engine_status: string | null;
  verdict: string | null;
  confidence: number | null;
  riskScore: number | null;
  evidence_refs: { storage_path: string }[];
  normalized_summary: { report_url?: string | null } | null;
  createdUtc: string;
}

type Transport = { kind: "binding"; fetch: (request: Request) => Promise<Response> } | { kind: "url"; base: string };

export function configuredSandbox(env: Env): Transport | null {
  if (env.SANDBOX_API) return { kind: "binding", fetch: (req) => env.SANDBOX_API!.fetch(req) };
  if (env.SANDBOX_API_URL) return { kind: "url", base: env.SANDBOX_API_URL.replace(/\/$/, "") };
  return null;
}

export async function sandboxFetch(env: Env, incoming: Request, path: string, init: RequestInit = {}): Promise<Response> {
  const transport = configuredSandbox(env);
  if (!transport) throw new Error("sandbox-api is not configured (no SANDBOX_API binding or SANDBOX_API_URL)");
  const headers = new Headers(init.headers);
  for (const name of FORWARDED_AUTH_HEADERS) {
    const value = incoming.headers.get(name);
    if (value && !headers.has(name)) headers.set(name, value);
  }
  const url = transport.kind === "binding" ? `https://sandbox-api.internal${path}` : `${transport.base}${path}`;
  const request = new Request(url, { ...init, headers });
  return transport.kind === "binding" ? transport.fetch(request) : fetch(request);
}

function jobStatus(sub: SandboxSubmission): string {
  if (sub.status === "queued") return "queued";
  switch (sub.engine_status) {
    case "submitted":
    case "running":
      return "running";
    case "completed":
      return "completed";
    case "failed":
    case "engine_error":
      return "failed";
    default:
      // Mock / not-submitted analyses are done the moment analyze returns.
      return sub.status === "analyzed" ? "completed" : sub.status;
  }
}

function environmentProfile(sub: SandboxSubmission): string | null {
  switch (sub.selected_engine) {
    case "browser":
      return "browser-run";
    case "cape":
      return "windows-cape";
    case "localMockEngine":
      return "mock";
    default:
      return sub.selected_engine;
  }
}

export function toSandboxJob(sub: SandboxSubmission): SandboxJobView {
  return {
    sandbox_job_id: sub.id,
    customer_id: sub.tenant_id,
    submitted_by: sub.source,
    submitted_at: sub.createdUtc ?? null,
    artefact_type: sub.artifact_type,
    artefact_name: sub.fileName ?? sub.sampleName ?? null,
    url: sub.url || null,
    source_case_id: sub.source_case_id ?? null,
    status: jobStatus(sub),
    verdict: sub.verdict ?? null,
    risk_score: sub.riskScore ?? sub.confidence ?? null,
    environment_profile: environmentProfile(sub),
    network_profile: null,
    report_url: sub.normalized_summary?.report_url ?? sub.evidence_refs?.[0]?.storage_path ?? null,
  };
}

export interface SubmitUrlBody {
  customer_id?: string;
  submitted_by?: string;
  url?: string;
  source_case_id?: string;
  source_alert_id?: string;
  environment_profile?: string;
  network_profile?: string;
}

/** The dashboard flags "sensitive" by sending source_alert_id = "sensitive" (App.tsx). */
export function isSensitive(body: { source_alert_id?: string | null }): boolean {
  return body.source_alert_id === "sensitive";
}

/** Create a submission in sandbox-api and analyse it straight away, returning the analysed
 * record. Throws with the upstream status on failure so the route can relay it. */
export async function submitAndAnalyse(env: Env, incoming: Request, create: { body: BodyInit; headers?: HeadersInit }): Promise<SandboxSubmission> {
  const created = await sandboxFetch(env, incoming, "/api/submissions", { method: "POST", body: create.body, headers: create.headers });
  if (!created.ok) throw new SandboxUpstreamError(created.status, await created.text());
  const record = (await created.json()) as SandboxSubmission;
  const analysed = await sandboxFetch(env, incoming, `/api/submissions/${encodeURIComponent(record.id)}/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  if (!analysed.ok) throw new SandboxUpstreamError(analysed.status, await analysed.text());
  return (await analysed.json()) as SandboxSubmission;
}

export class SandboxUpstreamError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: string
  ) {
    super(`sandbox-api returned ${status}`);
  }
}
