/** GCP Security Reviewer client: OAuth JWT bearer in production, emulator bearer in labs. */
import { CloudError, JsonTransport, type FetchImpl } from "./rest";

export interface GcpCredentials { project_id: string; client_email: string; private_key: string; token_uri?: string }
const enc = (v: string) => encodeURIComponent(v);
const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function pemBytes(pem: string): Uint8Array {
  const body = pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  if (!body) throw new Error("Service account JSON needs a PKCS8 private key");
  return Uint8Array.from(atob(body), (x) => x.charCodeAt(0));
}
export class GcpApi {
  private transport: JsonTransport;
  private token: string | null = null;
  private expires = 0;
  constructor(private credentials: GcpCredentials, private endpoint?: string, fetchImpl?: FetchImpl) {
    this.transport = new JsonTransport(fetchImpl);
  }
  get calls() { return this.transport.calls; }
  private url(service: string, path: string): string { return (this.endpoint?.replace(/\/$/, "") ?? `https://${service}.googleapis.com`) + path; }
  private async bearer(): Promise<string> {
    if (this.endpoint) return "floci-local";
    if (this.token && Date.now() < this.expires - 60_000) return this.token;
    const tokenUri = this.credentials.token_uri ?? "https://oauth2.googleapis.com/token";
    if (!/^https:\/\/(oauth2\.googleapis\.com|www\.googleapis\.com)\//.test(tokenUri)) throw new Error("Unsupported service account token URI");
    const now = Math.floor(Date.now() / 1000);
    const header = base64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
    const claims = base64url(new TextEncoder().encode(JSON.stringify({ iss: this.credentials.client_email, scope: "https://www.googleapis.com/auth/cloud-platform.read-only", aud: tokenUri, iat: now, exp: now + 3600 })));
    const input = `${header}.${claims}`;
    const key = await crypto.subtle.importKey("pkcs8", pemBytes(this.credentials.private_key), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const signature = base64url(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(input))));
    const response = await fetch(tokenUri, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${input}.${signature}` }) });
    const data: any = await response.json();
    if (!response.ok || !data.access_token) throw new CloudError(response.status, "OAuthToken", String(data.error_description ?? data.error ?? "token exchange failed"));
    this.token = String(data.access_token);
    this.expires = Date.now() + Number(data.expires_in ?? 3600) * 1000;
    return this.token;
  }
  private async headers() { return { authorization: `Bearer ${await this.bearer()}` }; }
  async buckets(): Promise<any[]> { return this.transport.all(this.url("storage", `/storage/v1/b?project=${enc(this.credentials.project_id)}`), await this.headers(), "items"); }
  async bucketIam(bucket: string): Promise<any> { return this.transport.get(this.url("storage", `/storage/v1/b/${enc(bucket)}/iam`), await this.headers()); }
  async firewalls(): Promise<any[]> { return this.transport.all(this.url("compute", `/compute/v1/projects/${enc(this.credentials.project_id)}/global/firewalls`), await this.headers()); }
  async accounts(): Promise<any[]> { return this.transport.all(this.url("iam", `/v1/projects/${enc(this.credentials.project_id)}/serviceAccounts`), await this.headers(), "accounts"); }
  async accountKeys(email: string): Promise<any[]> { return this.transport.all(this.url("iam", `/v1/projects/-/serviceAccounts/${enc(email)}/keys?keyTypes=USER_MANAGED`), await this.headers(), "keys"); }
  async keyRings(location: string): Promise<any[]> { return this.transport.all(this.url("cloudkms", `/v1/projects/${enc(this.credentials.project_id)}/locations/${enc(location)}/keyRings`), await this.headers(), "keyRings"); }
  async cryptoKeys(ring: string): Promise<any[]> { return this.transport.all(this.url("cloudkms", `/v1/${ring}/cryptoKeys`), await this.headers(), "cryptoKeys"); }
  async projectIam(): Promise<any> { return this.transport.postRead(this.url("cloudresourcemanager", `/v1/projects/${enc(this.credentials.project_id)}:getIamPolicy`), await this.headers()); }
}
