/**
 * A small, read-only AWS API client for the CSPM scanner: SigV4 signing (aws4fetch), the three
 * wire protocols the checks need (query/XML for IAM, STS and EC2; JSON 1.1 for CloudTrail and KMS;
 * REST/XML for S3), pagination and AWS error codes.
 *
 * `endpoint` points every service at one URL instead of *.amazonaws.com. That is how a Floci lab
 * (one emulator, one port) is scanned with exactly the same code as a real account. `fetchImpl`
 * lets the labs site route requests through a Cloudflare Container binding.
 *
 * Nothing here can write: the client only exposes the calls the checks make, and the credentials
 * it is given are expected to carry the AWS-managed SecurityAudit policy and nothing more.
 */
import { AwsClient } from "aws4fetch";
import { XMLParser } from "fast-xml-parser";

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface AwsTarget {
  credentials: AwsCredentials;
  /** Single endpoint for every service (Floci). Unset means real AWS. */
  endpoint?: string;
  fetchImpl?: (req: Request) => Promise<Response>;
}

export class AwsError extends Error {
  constructor(public code: string, public status: number, message: string) {
    super(`${code}: ${message}`);
  }
}

const ARRAYS = new Set(["member", "item", "Bucket", "Grant", "entry"]);
const xml = new XMLParser({ ignoreAttributes: true, removeNSPrefix: true, parseTagValue: false, isArray: (name) => ARRAYS.has(name) });

/** Normalises an XML list (`<x><member>..</member></x>`) to an array, whatever the parser made of it. */
export function list<T = any>(node: any, key = "member"): T[] {
  if (!node || node === "") return [];
  const v = node[key];
  return v === undefined ? [] : Array.isArray(v) ? v : [v];
}

export class AwsApi {
  private signer: AwsClient;
  calls = 0;
  constructor(private target: AwsTarget, private maxCalls = 900) {
    this.signer = new AwsClient({ ...target.credentials, retries: 0 });
  }

  private host(service: string, region: string): string {
    if (this.target.endpoint) return this.target.endpoint.replace(/\/+$/, "");
    if (service === "iam") return "https://iam.amazonaws.com";
    if (service === "sts") return "https://sts.amazonaws.com";
    return `https://${service}.${region}.amazonaws.com`;
  }

  private async send(service: string, region: string, url: string, init: RequestInit): Promise<Response> {
    if (++this.calls > this.maxCalls) throw new AwsError("ScanBudgetExceeded", 0, "the scan reached its API call limit; narrow the regions");
    const req = await this.signer.sign(url, { ...init, aws: { service, region: service === "iam" || service === "sts" ? "us-east-1" : region } } as never);
    return (this.target.fetchImpl ?? fetch)(req);
  }

  private static async xmlError(res: Response): Promise<AwsError> {
    const text = await res.text();
    const doc = xml.parse(text || "<x/>");
    const err = doc?.ErrorResponse?.Error ?? doc?.Response?.Errors?.Error ?? doc?.Error ?? {};
    const e = Array.isArray(err) ? err[0] : err;
    return new AwsError(String(e?.Code ?? `HTTP${res.status}`), res.status, String(e?.Message ?? text.slice(0, 200)));
  }

  /** Query protocol (IAM, STS, EC2). Returns the `<Action>Result>` node (IAM/STS) or the root (EC2). */
  async query(service: "iam" | "sts" | "ec2", region: string, action: string, params: Record<string, string> = {}): Promise<any> {
    const version = { iam: "2010-05-08", sts: "2011-06-15", ec2: "2016-11-15" }[service];
    const body = new URLSearchParams({ Action: action, Version: version, ...params });
    const res = await this.send(service, region, this.host(service, region) + "/", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" }, body: body.toString() });
    if (!res.ok) throw await AwsApi.xmlError(res);
    const doc = xml.parse(await res.text());
    return doc[`${action}Response`]?.[`${action}Result`] ?? doc[`${action}Response`] ?? doc;
  }

  /** IAM-style pagination (Marker / IsTruncated). */
  async queryAll(service: "iam", region: string, action: string, params: Record<string, string>, pick: (r: any) => any[]): Promise<any[]> {
    const out: any[] = [];
    let marker: string | undefined;
    for (let page = 0; page < 20; page++) {
      const r = await this.query(service, region, action, marker ? { ...params, Marker: marker } : params);
      out.push(...pick(r));
      if (String(r?.IsTruncated) !== "true") break;
      if (!r?.Marker || page === 19) throw new AwsError("IncompletePagination", 0, `${action} returned an incomplete page sequence`);
      marker = String(r.Marker);
    }
    return out;
  }

  /** JSON 1.1 protocol (CloudTrail, KMS). */
  async json(service: "cloudtrail" | "kms", region: string, target: string, body: object = {}): Promise<any> {
    const res = await this.send(service, region, this.host(service, region) + "/", {
      method: "POST",
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": target },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : {};
    if (!res.ok) {
      const code = String(data.__type ?? data.code ?? `HTTP${res.status}`).split("#").pop()!;
      throw new AwsError(code, res.status, String(data.message ?? data.Message ?? ""));
    }
    return data;
  }

  /** S3 REST, path-style. `sub` is a subresource like "policy" or "acl". Returns parsed XML, or
   * the raw text for `policy` (a JSON document). */
  async s3(region: string, bucket: string | null, sub?: string): Promise<any> {
    const base = this.target.endpoint ? this.host("s3", region) : region === "us-east-1" ? "https://s3.amazonaws.com" : `https://s3.${region}.amazonaws.com`;
    const url = `${base}/${bucket ? encodeURIComponent(bucket) : ""}${sub ? `?${sub}` : ""}`;
    const res = await this.send("s3", region, url, { method: "GET" });
    if (!res.ok) throw await AwsApi.xmlError(res);
    const text = await res.text();
    return sub === "policy" ? text : xml.parse(text || "<x/>");
  }

  /** S3 Control (account-level public access block). */
  async s3control(region: string, accountId: string): Promise<any> {
    const base = this.target.endpoint ? this.host("s3", region) : `https://${accountId}.s3-control.${region}.amazonaws.com`;
    const res = await this.send("s3", region, `${base}/v20180820/configuration/publicAccessBlock`, { method: "GET", headers: { "x-amz-account-id": accountId } });
    if (!res.ok) throw await AwsApi.xmlError(res);
    return xml.parse(await res.text());
  }
}
