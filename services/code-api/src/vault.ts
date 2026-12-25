/** AES-256-GCM for GitHub App private keys. The tenant and app id are bound in as additional data,
 * so an envelope copied onto another tenant's row does not decrypt. */
import { ApiError } from "./env";

const enc = new TextEncoder();
const b64 = (bytes: Uint8Array) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
const unb64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

async function key(secret: string | undefined): Promise<CryptoKey> {
  if (!secret || !/^[a-f0-9]{64}$/i.test(secret)) throw new ApiError("GitHub connections are not switched on yet: the CODE_VAULT_KEY secret is missing.", 503);
  return crypto.subtle.importKey("raw", Uint8Array.from(secret.match(/../g)!, (b) => parseInt(b, 16)), "AES-GCM", false, ["encrypt", "decrypt"]);
}
const context = (tenant: string, appId: number) => enc.encode(JSON.stringify(["basyrix-code-github-v1", tenant, appId]));

export async function assertVault(secret: string | undefined): Promise<void> {
  await key(secret);
}

export async function seal(secret: string | undefined, tenant: string, appId: number, value: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: context(tenant, appId) }, await key(secret), enc.encode(value));
  return JSON.stringify({ v: 1, iv: b64(iv), data: b64(new Uint8Array(data)) });
}

export async function unseal(secret: string | undefined, tenant: string, appId: number, envelope: string): Promise<string> {
  const k = await key(secret);
  try {
    const e = JSON.parse(envelope) as { v: number; iv: string; data: string };
    if (e.v !== 1) throw new Error("version");
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(e.iv), additionalData: context(tenant, appId) }, k, unb64(e.data)));
  } catch {
    throw new ApiError("The saved GitHub credential cannot be read. Disconnect GitHub and connect it again.", 503);
  }
}
