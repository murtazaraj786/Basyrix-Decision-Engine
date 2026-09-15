/**
 * BrowserEngine -- URL / phishing-link detonation on Cloudflare Browser Run.
 *
 * A real headless Chrome, driven by @cloudflare/puppeteer from this Worker, follows the link the
 * way a victim's browser would and records what phishing triage actually needs: the full redirect
 * chain and final landing URL, page title, every form (and whether one asks for a password), the
 * hosts contacted, cookies set, and a screenshot. It replaces secops/sandbox/engines/lookylooEngine.js,
 * which assumed a Lookyloo instance on localhost the Worker could never reach.
 *
 * Cost posture -- this engine can spend browser time, so it is the one place overage is possible,
 * and it is structurally prevented: every launch goes through store.reserveBrowserSlot (per-day
 * seconds budget + in-flight cap, both under the plan's included allowance), and the browser is
 * closed in a finally block on every path. An unclosed session keeps billing until it times out;
 * that is the standard way people burn their allowance, so `close()` is not optional here.
 *
 * The capture and the verdict are separated so both can be tested without a browser:
 * captureUrl() takes a launcher, assessCapture() is pure.
 */
import puppeteer from "@cloudflare/puppeteer";
import { isBrowserConfigured } from "../config";
import { deleteBrowserResult, deleteEvidenceForJob, getBrowserResult, listEvidence, releaseBrowserSlot, reserveBrowserSlot, saveBrowserResult, saveEvidence, utcDay } from "../store";
import type { Capabilities, Engine, EngineContext, EvidenceRef, StatusResult, SubmitInput, SubmitResult, Summary } from "./types";

// ---- the minimal browser surface this engine uses (so tests can fake it) ----

export interface CapturedRequest {
  url(): string;
  isNavigationRequest(): boolean;
}
export interface CapturedResponse {
  url(): string;
  status(): number;
  request(): CapturedRequest;
}
export interface PageLike {
  on(event: "request", handler: (req: CapturedRequest) => void): unknown;
  on(event: "response", handler: (res: CapturedResponse) => void): unknown;
  setUserAgent(ua: string): Promise<void>;
  setViewport(v: { width: number; height: number }): Promise<void>;
  goto(url: string, options: { waitUntil: "networkidle2" | "load" | "domcontentloaded"; timeout: number }): Promise<{ status(): number } | null>;
  url(): string;
  title(): Promise<string>;
  evaluate(script: string): Promise<unknown>;
  screenshot(options: { type: "jpeg"; quality: number; encoding: "base64" }): Promise<string>;
  cookies(): Promise<unknown[]>;
}
export interface BrowserLike {
  newPage(): Promise<PageLike>;
  close(): Promise<void>;
}
export type Launcher = () => Promise<BrowserLike>;

export interface FormInfo {
  action: string;
  method: string;
  inputs: { type: string; name: string }[];
}

export interface CaptureResult {
  input_url: string;
  final_url: string;
  http_status: number | null;
  title: string;
  redirect_chain: { url: string; status: number }[];
  contacted_hosts: string[];
  requests_count: number;
  detected_forms: FormInfo[];
  credential_field_detected: boolean;
  cookies_set: number;
  screenshot_b64: string | null;
  duration_ms: number;
  error: string | null;
}

const DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

/** The page-side probe, evaluated inside the captured page. Kept as a string so this module needs
 * no DOM lib (which clashes with the Workers types); plain DOM only, no closures over Worker state. */
export const COLLECT_FORMS_SCRIPT = `(() => Array.from(document.forms).map((f) => ({
  action: f.action || "",
  method: (f.method || "get").toLowerCase(),
  inputs: Array.from(f.elements)
    .filter((e) => e instanceof HTMLInputElement)
    .map((e) => ({ type: (e.type || "text").toLowerCase(), name: e.name || "" })),
})))()`;

export async function captureUrl(launch: Launcher, url: string, opts: { timeoutMs: number; userAgent?: string }): Promise<CaptureResult> {
  const started = Date.now();
  const result: CaptureResult = {
    input_url: url,
    final_url: url,
    http_status: null,
    title: "",
    redirect_chain: [],
    contacted_hosts: [],
    requests_count: 0,
    detected_forms: [],
    credential_field_detected: false,
    cookies_set: 0,
    screenshot_b64: null,
    duration_ms: 0,
    error: null,
  };
  const hosts = new Set<string>();
  let browser: BrowserLike | null = null;
  try {
    browser = await launch();
    const page = await browser.newPage();
    await page.setUserAgent(opts.userAgent ?? DEFAULT_UA);
    await page.setViewport({ width: 1280, height: 800 });
    page.on("request", (req) => {
      result.requests_count += 1;
      const h = hostOf(req.url());
      if (h) hosts.add(h);
    });
    page.on("response", (res) => {
      if (res.request().isNavigationRequest()) result.redirect_chain.push({ url: res.url(), status: res.status() });
    });
    const response = await page.goto(url, { waitUntil: "networkidle2", timeout: opts.timeoutMs });
    result.http_status = response ? response.status() : null;
    result.final_url = page.url();
    result.title = await page.title();
    const forms = await page.evaluate(COLLECT_FORMS_SCRIPT);
    result.detected_forms = Array.isArray(forms) ? (forms as FormInfo[]) : [];
    result.credential_field_detected = result.detected_forms.some((f) => f.inputs.some((i) => i.type === "password"));
    result.cookies_set = (await page.cookies()).length;
    result.screenshot_b64 = await page.screenshot({ type: "jpeg", quality: 55, encoding: "base64" });
  } catch (error) {
    result.error = error instanceof Error ? error.message : String(error);
  } finally {
    // Not optional: an unclosed browser keeps consuming browser time until it times out.
    if (browser) {
      try {
        await browser.close();
      } catch {
        // Nothing more to do -- the session will time out on its own; the budget ledger already
        // charged a full reservation for it.
      }
    }
  }
  result.contacted_hosts = [...hosts].sort();
  result.duration_ms = Date.now() - started;
  return result;
}

// ---- verdict ----

export interface Assessment {
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  confidence: number;
  score: number;
  findings: string[];
}

/** Brand tokens a phishing page typically imitates; each pairs a keyword with the host fragment a
 * legitimate page would live under. A credential form mentioning the brand on any other host is
 * the classic phishing shape. */
const BRANDS: { token: string; hosts: string[] }[] = [
  { token: "microsoft", hosts: ["microsoft.com", "microsoftonline.com", "live.com", "office.com"] },
  { token: "office 365", hosts: ["microsoft.com", "microsoftonline.com", "office.com"] },
  { token: "outlook", hosts: ["live.com", "office.com", "microsoft.com"] },
  { token: "onedrive", hosts: ["live.com", "microsoft.com"] },
  { token: "sharepoint", hosts: ["sharepoint.com", "microsoft.com"] },
  { token: "google", hosts: ["google.com", "google.co.uk"] },
  { token: "gmail", hosts: ["google.com"] },
  { token: "apple", hosts: ["apple.com", "icloud.com"] },
  { token: "icloud", hosts: ["apple.com", "icloud.com"] },
  { token: "paypal", hosts: ["paypal.com"] },
  { token: "amazon", hosts: ["amazon.com", "amazon.co.uk"] },
  { token: "netflix", hosts: ["netflix.com"] },
  { token: "docusign", hosts: ["docusign.com", "docusign.net"] },
  { token: "dropbox", hosts: ["dropbox.com"] },
  { token: "adobe", hosts: ["adobe.com"] },
  { token: "dhl", hosts: ["dhl.com", "dhl.co.uk"] },
  { token: "hmrc", hosts: ["gov.uk"] },
  { token: "linkedin", hosts: ["linkedin.com"] },
];

function hostMatches(host: string, allowed: string[]): boolean {
  return allowed.some((a) => host === a || host.endsWith(`.${a}`));
}

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
}

/** Pure scoring over a capture. Deliberately heuristic and legible -- each finding is a named
 * signal an analyst can see, not a black-box number. */
export function assessCapture(capture: CaptureResult): Assessment {
  if (capture.error && !capture.final_url) return { verdict: "unknown", confidence: 0, score: 0, findings: ["capture_failed"] };
  const findings: string[] = [];
  let score = 0;

  const inputHost = hostOf(capture.input_url);
  const finalHost = hostOf(capture.final_url);
  const haystack = `${capture.title} ${capture.detected_forms.map((f) => f.action).join(" ")}`.toLowerCase();

  if (capture.credential_field_detected) {
    score += 40;
    findings.push("credential_form");
    if (capture.final_url.startsWith("http:")) {
      score += 10;
      findings.push("credential_form_over_http");
    }
    const offsite = capture.detected_forms.some((f) => f.inputs.some((i) => i.type === "password") && f.action && hostOf(f.action) && hostOf(f.action) !== finalHost);
    if (offsite) {
      score += 15;
      findings.push("form_posts_offsite");
    }
  }

  const brand = BRANDS.find((b) => haystack.includes(b.token));
  if (brand && finalHost && !hostMatches(finalHost, brand.hosts)) {
    score += capture.credential_field_detected ? 35 : 15;
    findings.push(`brand_impersonation:${brand.token.replace(/\s+/g, "_")}`);
  }

  if (inputHost && finalHost && inputHost.replace(/^www\./, "") !== finalHost.replace(/^www\./, "")) {
    score += 15;
    findings.push("cross_host_redirect");
  }
  if (capture.redirect_chain.length >= 3) {
    score += 10;
    findings.push("long_redirect_chain");
  }
  if (finalHost && isIpLiteral(finalHost)) {
    score += 15;
    findings.push("ip_literal_host");
  }
  if (capture.error) {
    findings.push("capture_incomplete");
  }

  score = Math.min(100, score);
  if (score >= 70) return { verdict: "malicious", confidence: Math.min(95, score), score, findings };
  if (score >= 35) return { verdict: "suspicious", confidence: Math.min(90, score), score, findings };
  // A clean read is only as confident as the capture was complete.
  return { verdict: "clean", confidence: capture.error ? 30 : 60, score, findings };
}

export function summarise(capture: CaptureResult, assessment: Assessment): string {
  const hops = capture.redirect_chain.length;
  const parts = [
    `Landed on ${hostOf(capture.final_url) || capture.final_url}`,
    hops > 1 ? `after ${hops} navigation hops` : null,
    capture.credential_field_detected ? "credential form present" : "no credential form",
    assessment.findings.length ? `signals: ${assessment.findings.join(", ")}` : "no risk signals",
    capture.error ? `capture error: ${capture.error}` : null,
  ].filter(Boolean);
  return parts.join("; ") + ".";
}

// ---- the engine ----

export class BrowserEngine implements Engine {
  readonly name = "browser";
  /** Captures complete inside submit(); there is no later "running" state to poll. */
  readonly completesSynchronously = true;

  constructor(
    private readonly ctx: EngineContext,
    private readonly launcher?: Launcher
  ) {}

  private configured(): boolean {
    return isBrowserConfigured(this.ctx.cfg);
  }

  private launch(): Promise<BrowserLike> {
    if (this.launcher) return this.launcher();
    const binding = this.ctx.env.BROWSER;
    if (!binding) throw new Error("BROWSER binding missing");
    return puppeteer.launch(binding) as unknown as Promise<BrowserLike>;
  }

  async submit(input: SubmitInput): Promise<SubmitResult> {
    if (!this.configured()) return { engine_job_id: null, status: "engine_not_configured", engine: this.name };
    if (input.artifact_type !== "url") return { engine_job_id: null, status: "unsupported_artifact_type", engine: this.name };
    if (!input.url) return { engine_job_id: null, status: "missing_url", engine: this.name };
    let target: URL;
    try {
      target = new URL(input.url);
    } catch {
      return { engine_job_id: null, status: "invalid_url", engine: this.name };
    }
    if (target.protocol !== "http:" && target.protocol !== "https:") return { engine_job_id: null, status: "invalid_url", engine: this.name };

    const { db, cfg, tenantId } = this.ctx;
    const day = utcDay();
    const slot = await reserveBrowserSlot(db, day, cfg.browser);
    if (!slot.ok) return { engine_job_id: null, status: slot.reason, engine: this.name };

    const engineJobId = `browser-${crypto.randomUUID().slice(0, 8)}`;
    const started = Date.now();
    let capture: CaptureResult;
    try {
      capture = await captureUrl(() => this.launch(), target.toString(), { timeoutMs: cfg.browser.captureTimeoutMs });
    } finally {
      await releaseBrowserSlot(db, day, (Date.now() - started) / 1000);
    }

    const assessment = assessCapture(capture);
    const evidence: EvidenceRef[] = [];
    if (capture.screenshot_b64) {
      const evidenceId = `${engineJobId}-screenshot`;
      await saveEvidence(db, {
        id: evidenceId,
        tenant_id: tenantId,
        engine_job_id: engineJobId,
        submission_id: input.submission_id ?? null,
        evidence_type: "screenshot",
        file_name: "landing-page.jpg",
        content_type: "image/jpeg",
        body_b64: capture.screenshot_b64,
        created_at: new Date().toISOString(),
      });
      evidence.push(evidenceRef(evidenceId, input.submission_id ?? null, "screenshot", "landing-page.jpg", "image/jpeg"));
    }

    // The image lives in evidence, not the summary; the capture's error is renamed so it can't be
    // mistaken for the Summary-level `error` that means "no result at all".
    const { screenshot_b64: _omit, error: captureError, ...captureWithoutImage } = capture;
    const summary: Summary = {
      engine: this.name,
      engine_job_id: engineJobId,
      status: captureError && !capture.title ? "failed" : "completed",
      verdict: assessment.verdict,
      confidence: assessment.confidence,
      summary: summarise(capture, assessment),
      findings: assessment.findings,
      risk_score: assessment.score,
      capture_error: captureError,
      ...captureWithoutImage,
      evidence_refs: evidence,
      raw_engine_refs: { engine_job_id: engineJobId },
    };
    await saveBrowserResult(db, { id: engineJobId, tenant_id: tenantId, submission_id: input.submission_id ?? null, summary });
    return { engine_job_id: engineJobId, status: summary.status, engine: this.name };
  }

  async getStatus(engineJobId: string): Promise<StatusResult> {
    if (!this.configured()) return { engine_job_id: engineJobId, status: "engine_not_configured" };
    const result = await getBrowserResult(this.ctx.db, engineJobId);
    if (!result) return { engine_job_id: engineJobId, status: "not_found" };
    return { engine_job_id: engineJobId, status: String(result.status ?? "completed") };
  }

  async getSummary(engineJobId: string): Promise<Summary> {
    if (!this.configured()) return { engine: this.name, engine_job_id: engineJobId, status: "engine_not_configured", verdict: null, confidence: null, evidence_refs: [], error: "engine_not_configured" };
    const result = await getBrowserResult(this.ctx.db, engineJobId);
    if (!result) return { engine: this.name, engine_job_id: engineJobId, status: "not_found", verdict: null, confidence: null, evidence_refs: [], error: "job_not_found" };
    return result as unknown as Summary;
  }

  async getEvidence(engineJobId: string, submissionId?: string): Promise<EvidenceRef[]> {
    if (!this.configured()) return [];
    const rows = await listEvidence(this.ctx.db, engineJobId);
    return rows.map((r) => evidenceRef(r.id, submissionId ?? r.submission_id, r.evidence_type, r.file_name, r.content_type));
  }

  async cancel(engineJobId: string) {
    return { engine_job_id: engineJobId, cancelled: false, reason: "capture_is_synchronous" };
  }

  async cleanup(engineJobId: string) {
    if (!this.configured()) return { engine_job_id: engineJobId, cleaned: false, reason: "engine_not_configured" };
    await deleteEvidenceForJob(this.ctx.db, engineJobId);
    await deleteBrowserResult(this.ctx.db, engineJobId);
    return { engine_job_id: engineJobId, cleaned: true };
  }

  async capabilities(): Promise<Capabilities> {
    return {
      engine: this.name,
      description: "Cloudflare Browser Run: renders the URL in a real headless Chrome on this account and records redirects, forms, hosts, cookies and a screenshot.",
      supported_artifact_types: ["url"],
      real_execution: true,
      requires_config: true,
      enabled: this.ctx.cfg.browser.enabled,
      configured: this.configured(),
    };
  }
}

function evidenceRef(id: string, submissionId: string | null, type: string, fileName: string, contentType: string): EvidenceRef {
  return {
    evidence_id: id,
    evidence_type: type,
    file_name: fileName,
    content_type: contentType,
    // Brokered through this API -- never a link into the engine.
    storage_path: submissionId ? `/api/submissions/${submissionId}/evidence/${id}` : `/api/evidence/${id}`,
  };
}
