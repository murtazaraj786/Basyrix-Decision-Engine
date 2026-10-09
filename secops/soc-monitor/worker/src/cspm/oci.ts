/** OCI read-only API client with RSA request signing for real tenancies. */
import { CloudError, JsonTransport, type FetchImpl } from "./rest";

export interface OciCredentials { tenancy_ocid: string; user_ocid: string; fingerprint: string; private_key: string; region: string }
const enc = (s: string) => encodeURIComponent(s);
function derLen(n: number): Uint8Array { if (n < 128) return Uint8Array.of(n); const bytes = []; for (; n; n >>= 8) bytes.unshift(n & 255); return Uint8Array.of(0x80 | bytes.length, ...bytes); }
function concat(...parts: Uint8Array[]): Uint8Array { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { out.set(p, at); at += p.length; } return out; }
function der(tag: number, value: Uint8Array): Uint8Array { return concat(Uint8Array.of(tag), derLen(value.length), value); }
function pkcs8(pem: string): Uint8Array {
  const pkcs1 = pem.includes("BEGIN RSA PRIVATE KEY");
  const body = pem.replace(/-----BEGIN (?:RSA )?PRIVATE KEY-----|-----END (?:RSA )?PRIVATE KEY-----|\s/g, "");
  if (!body) throw new Error("OCI connection needs an RSA private key");
  const bytes = Uint8Array.from(atob(body), (x) => x.charCodeAt(0));
  if (!pkcs1) return bytes;
  const rsaOid = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
  return der(0x30, concat(Uint8Array.of(0x02, 0x01, 0x00), rsaOid, der(0x04, bytes)));
}
export class OciApi {
  private transport: JsonTransport;
  private signingKey: CryptoKey | null = null;
  constructor(private credentials: OciCredentials, private endpoint?: string, fetchImpl?: FetchImpl) { this.transport = new JsonTransport(fetchImpl); }
  get calls() { return this.transport.calls; }
  private url(service: "identity" | "objectstorage", path: string): string { return (this.endpoint?.replace(/\/$/, "") ?? `https://${service}.${this.credentials.region}.oraclecloud.com`) + path; }
  private async headers(url: string): Promise<HeadersInit> {
    if (this.endpoint) return { authorization: "floci-local" };
    if (!this.signingKey) this.signingKey = await crypto.subtle.importKey("pkcs8", pkcs8(this.credentials.private_key), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const parsed = new URL(url), date = new Date().toUTCString();
    const signed = `date: ${date}\n(request-target): get ${parsed.pathname}${parsed.search}\nhost: ${parsed.host}`;
    const signature = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", this.signingKey, new TextEncoder().encode(signed)))));
    return { date, authorization: `Signature version="1",keyId="${this.credentials.tenancy_ocid}/${this.credentials.user_ocid}/${this.credentials.fingerprint}",algorithm="rsa-sha256",headers="date (request-target) host",signature="${signature}"` };
  }
  private async get(service: "identity" | "objectstorage", path: string): Promise<any> { const url = this.url(service, path); return this.transport.get(url, await this.headers(url)); }
  async namespace(): Promise<string> { return String(await this.get("objectstorage", "/n")); }
  async compartments(): Promise<any[]> {
    const root = this.credentials.tenancy_ocid;
    const body = await this.get("identity", `/20160918/compartments?compartmentId=${enc(root)}&compartmentIdInSubtree=true`);
    return [{ id: root }, ...(Array.isArray(body) ? body : [])];
  }
  async policies(compartment: string): Promise<any[]> {
    const body = await this.get("identity", `/20160918/policies?compartmentId=${enc(compartment)}`);
    return Array.isArray(body) ? body : [];
  }
  async buckets(namespace: string, compartment: string): Promise<any[]> {
    const body = await this.get("objectstorage", `/n/${enc(namespace)}/b?compartmentId=${enc(compartment)}`);
    return Array.isArray(body) ? body : [];
  }
  async bucket(namespace: string, name: string): Promise<any> { return this.get("objectstorage", `/n/${enc(namespace)}/b/${enc(name)}`); }
}
