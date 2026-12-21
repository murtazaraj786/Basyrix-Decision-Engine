import { afterEach, describe, expect, it, vi } from "vitest";
import { GcpApi } from "../src/cspm/gcp";
import { GCP_CHECKS } from "../src/cspm/checks-gcp";
import { AzureApi } from "../src/cspm/azure";
import { AZURE_CHECKS } from "../src/cspm/checks-azure";
import { OciApi } from "../src/cspm/oci";
import { OCI_CHECKS } from "../src/cspm/checks-oci";
import { CloudError } from "../src/cspm/rest";

afterEach(() => vi.unstubAllGlobals());
const pem = (bytes: ArrayBuffer) => `-----BEGIN PRIVATE KEY-----\n${Buffer.from(bytes).toString("base64")}\n-----END PRIVATE KEY-----`;
async function rsa() {
  const keys = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  return { private_key: pem(await crypto.subtle.exportKey("pkcs8", keys.privateKey)), publicKey: keys.publicKey };
}

describe("multi-cloud authentication and checks", () => {
  it("exchanges a GCP service-account JWT for a read-only OAuth token", async () => {
    const key = await rsa();
    let tokenBody = "", authorization = "";
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init: RequestInit) => {
      tokenBody = String(init.body);
      return Response.json({ access_token: "read-token", expires_in: 3600 });
    }));
    const api = new GcpApi({ project_id: "project-1", client_email: "scanner@project-1.iam.gserviceaccount.com", private_key: key.private_key }, undefined, async (req) => {
      authorization = req.headers.get("authorization") ?? "";
      return Response.json({ bindings: [] });
    });
    expect(await api.projectIam()).toEqual({ bindings: [] });
    expect(tokenBody).toContain("jwt-bearer");
    expect(authorization).toBe("Bearer read-token");
  });

  it("requests Azure ARM with a service-principal token", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ access_token: "arm-token", expires_in: 3600 })));
    let seen = "";
    const api = new AzureApi({ tenant_id: "tenant", client_id: "client", client_secret: "secret", subscription_id: "sub" }, undefined, async (req) => {
      seen = req.headers.get("authorization") ?? "";
      return Response.json({ value: [] });
    });
    expect(await api.resourceGroups()).toEqual([]);
    expect(seen).toBe("Bearer arm-token");
  });

  it("signs OCI GET requests with the configured API key", async () => {
    const key = await rsa();
    let signed = "";
    const api = new OciApi({ tenancy_ocid: "ocid1.tenancy.test", user_ocid: "ocid1.user.test", fingerprint: "aa:bb", private_key: key.private_key, region: "us-ashburn-1" }, undefined, async (req) => {
      signed = req.headers.get("authorization") ?? "";
      return Response.json([]);
    });
    await api.compartments();
    expect(signed).toContain('keyId="ocid1.tenancy.test/ocid1.user.test/aa:bb"');
    expect(signed).toContain('algorithm="rsa-sha256"');
  });

  it("finds old GCP user-managed keys and keeps permission failures as errors", async () => {
    const old = GCP_CHECKS.find((c) => c.id === "gcp-old-service-keys")!;
    const api = { accounts: async () => [{ email: "scanner@example.test" }], accountKeys: async () => [{ name: "old-key", keyType: "USER_MANAGED", validAfterTime: "2025-01-01T00:00:00Z" }] };
    expect(await old.run({ api: api as any, project: "p", regions: ["us-central1"], now: new Date("2026-10-09") })).toMatchObject([{ resource: "old-key", status: "fail" }]);
    const publicIam = GCP_CHECKS.find((c) => c.id === "gcp-bucket-public-iam")!;
    const denied = { buckets: async () => [{ name: "bucket" }], bucketIam: async () => { throw new CloudError(403, "PERMISSION_DENIED", "denied"); } };
    expect(await publicIam.run({ api: denied as any, project: "p", regions: ["us-central1"] })).toMatchObject([{ status: "error", detail: "missing permission" }]);
  });

  it("flags public Azure containers from an ARM value list", async () => {
    const check = AZURE_CHECKS.find((c) => c.id === "azure-blob-public")!;
    const api = { resources: async () => [{ id: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/account", name: "account", location: "eastus", properties: { allowBlobPublicAccess: true } }], children: async () => [{ id: "account/public", properties: { publicAccess: "Container" } }, { id: "account/private", properties: { publicAccess: "None" } }] };
    const results = await check.run({ api: api as any, subscription: "sub", regions: ["eastus"] });
    expect(results).toContainEqual(expect.objectContaining({ resource: "account/public", status: "fail" }));
    expect(results).toContainEqual(expect.objectContaining({ resource: "account/private", status: "pass" }));
    const denied = { ...api, children: async () => { throw new CloudError(403, "AuthorizationFailed", "denied"); } };
    expect(await check.run({ api: denied as any, subscription: "sub", regions: ["eastus"] })).toContainEqual(expect.objectContaining({ resource: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/account", status: "error" }));
  });

  it("flags a public OCI bucket and passes a private one", async () => {
    const check = OCI_CHECKS.find((c) => c.id === "oci-public-bucket")!;
    const api = { namespace: async () => "ns", compartments: async () => [{ id: "root" }], buckets: async () => [{ name: "public" }, { name: "private" }], bucket: async (_ns: string, name: string) => ({ publicAccessType: name === "public" ? "ObjectRead" : "NoPublicAccess" }) };
    const results = await check.run({ api: api as any, tenancy: "root", regions: ["us-ashburn-1"] });
    expect(results.map((r) => r.status)).toEqual(["fail", "pass"]);
  });
});
