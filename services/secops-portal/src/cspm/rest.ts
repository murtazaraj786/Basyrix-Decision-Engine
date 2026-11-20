/** Shared read-only JSON transport for GCP, Azure and OCI. */
export class CloudError extends Error {
  constructor(public status: number, public code: string, message: string) { super(`${code}: ${message}`); }
}
export type FetchImpl = (request: Request) => Promise<Response>;
export class JsonTransport {
  calls = 0;
  constructor(private fetchImpl: FetchImpl = fetch, private maxCalls = 900) {}
  async get(url: string, headers: HeadersInit = {}): Promise<any> {
    return this.request("GET", url, headers);
  }
  /** Some read APIs (for example GCP :getIamPolicy) use POST on the wire. */
  async postRead(url: string, headers: HeadersInit = {}, body: object = {}): Promise<any> {
    return this.request("POST", url, { ...headers, "content-type": "application/json" }, JSON.stringify(body));
  }
  private async request(method: "GET" | "POST", url: string, headers: HeadersInit, requestBody?: string): Promise<any> {
    if (++this.calls > this.maxCalls) throw new CloudError(0, "ScanBudgetExceeded", "the scan reached its API call limit");
    const res = await this.fetchImpl(new Request(url, { method, headers, body: requestBody }));
    const raw = await res.text();
    let body: any = {};
    try { body = raw ? JSON.parse(raw) : {}; } catch { if (res.ok) throw new CloudError(res.status, "InvalidResponse", "cloud API returned invalid JSON"); }
    if (!res.ok) throw new CloudError(res.status, String(body.error?.code ?? body.code ?? res.headers.get("x-ms-error-code") ?? `HTTP${res.status}`), String(body.error?.message ?? body.message ?? raw.slice(0, 160)));
    return body;
  }
  async all(url: string, headers: HeadersInit, items = "items", token = "nextPageToken", pageParam = "pageToken"): Promise<any[]> {
    const out: any[] = [];
    let next: string | null = null;
    for (let page = 0; page < 20; page++) {
      const u = new URL(url);
      if (next) u.searchParams.set(pageParam, next);
      const body = await this.get(u.toString(), headers);
      out.push(...(Array.isArray(body[items]) ? body[items] : []));
      next = body[token] ?? null;
      if (!next) return out;
    }
    throw new CloudError(0, "IncompletePagination", "cloud API returned too many pages");
  }
}

export interface CloudCheckResult { resource: string; status: "pass" | "fail" | "error"; detail: string }
export interface CloudCheck<C> {
  id: string; title: string; severity: "low" | "medium" | "high" | "critical";
  service: string; cis: string; remediation: string; run(ctx: C): Promise<CloudCheckResult[]>;
}
export const verdict = (resource: string, failed: boolean, detail: string): CloudCheckResult => ({ resource, status: failed ? "fail" : "pass", detail });
export const problem = (resource: string, e: unknown): CloudCheckResult => ({ resource, status: "error", detail: e instanceof CloudError && (e.status === 401 || e.status === 403 || /permission|authorized|denied/i.test(e.code)) ? "missing permission" : e instanceof Error ? e.message : String(e) });
export async function isolated(resource: string, fn: () => Promise<CloudCheckResult>): Promise<CloudCheckResult> { try { return await fn(); } catch (e) { return problem(resource, e); } }
export async function runChecks<C>(checks: CloudCheck<C>[], ctx: C): Promise<Array<CloudCheckResult & { check: CloudCheck<C> }>> {
  const out: Array<CloudCheckResult & { check: CloudCheck<C> }> = [];
  for (const check of checks) {
    try { for (const r of await check.run(ctx)) out.push({ ...r, check }); }
    catch (e) { out.push({ ...problem(check.id, e), check }); }
  }
  return out;
}
