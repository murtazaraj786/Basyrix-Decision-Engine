/** Azure ARM Reader client. Production uses service-principal client credentials. */
import { CloudError, JsonTransport, type FetchImpl } from "./rest";

export interface AzureCredentials { tenant_id: string; client_id: string; client_secret: string; subscription_id: string }
export class AzureApi {
  private transport: JsonTransport;
  private token: string | null = null;
  private expires = 0;
  constructor(private credentials: AzureCredentials, private endpoint?: string, fetchImpl?: FetchImpl) { this.transport = new JsonTransport(fetchImpl); }
  get calls() { return this.transport.calls; }
  private base() { return this.endpoint?.replace(/\/$/, "") ?? "https://management.azure.com"; }
  private async bearer(): Promise<string> {
    if (this.endpoint) return "floci-local";
    if (this.token && Date.now() < this.expires - 60_000) return this.token;
    const url = `https://login.microsoftonline.com/${encodeURIComponent(this.credentials.tenant_id)}/oauth2/v2.0/token`;
    const response = await fetch(url, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: this.credentials.client_id, client_secret: this.credentials.client_secret, grant_type: "client_credentials", scope: "https://management.azure.com/.default" }) });
    const body: any = await response.json();
    if (!response.ok || !body.access_token) throw new CloudError(response.status, "OAuthToken", String(body.error_description ?? body.error ?? "token exchange failed"));
    this.token = String(body.access_token);
    this.expires = Date.now() + Number(body.expires_in ?? 3600) * 1000;
    return this.token;
  }
  private async headers() { return { authorization: `Bearer ${await this.bearer()}` }; }
  private async all(path: string): Promise<any[]> {
    const out: any[] = [];
    let url: string | null = this.base() + path;
    for (let page = 0; page < 20 && url; page++) {
      const body = await this.transport.get(url, await this.headers());
      if (!Array.isArray(body.value)) throw new CloudError(0, "InvalidResponse", "ARM list response did not contain value");
      out.push(...body.value);
      url = body.nextLink ? String(body.nextLink) : null;
      if (url) {
        const next = new URL(url, this.base());
        if (!this.endpoint && next.origin !== this.base()) throw new CloudError(0, "InvalidPagination", "ARM returned a pagination URL on a different host");
        url = this.base() + next.pathname + next.search;
      }
    }
    if (url) throw new CloudError(0, "IncompletePagination", "ARM returned too many pages");
    return out;
  }
  private scope() { return `/subscriptions/${encodeURIComponent(this.credentials.subscription_id)}`; }
  async resources(provider: string, type: string, version: string): Promise<any[]> {
    const out: any[] = [];
    for (const group of await this.resourceGroups()) out.push(...await this.all(`/${String(group.id).replace(/^\/+/, "")}/providers/${provider}/${type}?api-version=${version}`));
    return out;
  }
  async children(id: string, type: string, version: string): Promise<any[]> { return this.all(`/${id.replace(/^\/+/, "")}/${type}?api-version=${version}`); }
  async resourceGroups(): Promise<any[]> { return this.all(`${this.scope()}/resourcegroups?api-version=2021-04-01`); }
}
