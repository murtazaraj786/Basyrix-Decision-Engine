export const SETUP_PROVIDERS = ["anthropic", "openai", "openrouter", "torq"] as const;
export type SetupProvider = (typeof SETUP_PROVIDERS)[number];

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const credentialField = /(?:api.?key|access.?key|signing.?key|access.?token|refresh.?token|client.?secret|private.?key|password|credentials?|authorization|bearer|secret|token)$/i;
const credentialValue = /^(?:Bearer\s+\S+|sk-[\w-]{8,}|sk-ant-[\w-]+|gh[pousr]_[\w]+|xox[baprs]-[\w-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----)|:\/\/[^\s/@]+:[^\s/@]+@/i;

// Legacy values must never be returned to settings clients. New writes reject any such fields.
export function scrubSetupSettings(value: unknown): { clean: unknown; removed: boolean } {
  let removed = false;
  function visit(entry: unknown, path: string[]): unknown {
    if (typeof entry === "string" && credentialValue.test(entry.trim())) {
      removed = true;
      return null;
    }
    if (Array.isArray(entry)) return entry.map((item) => visit(item, path));
    if (typeof entry !== "object" || entry === null) return entry;
    return Object.fromEntries(Object.entries(entry).flatMap(([key, item]) => {
      const normalized = key.replace(/[^a-z0-9]/gi, "").toLowerCase();
      const legacy = path[0] === "council" && ["anthropic", "openai", "openrouter", "byok"].includes(normalized)
        || path[0] === "automation_tools" && normalized === "torq" && typeof item === "string";
      if (credentialField.test(normalized) || legacy) {
        removed = true;
        return [];
      }
      return [[key, visit(item, [...path, key])]];
    }));
  }
  return { clean: visit(value, []), removed };
}

export function setupOwner(provider: SetupProvider, subject: string): string {
  return provider === "torq" ? "" : subject;
}

async function vaultKey(secret: string | undefined): Promise<CryptoKey> {
  if (!secret || !/^[a-f0-9]{64}$/i.test(secret)) throw new Error("Setup vault key is unavailable");
  return crypto.subtle.importKey("raw", Uint8Array.from(secret.match(/../g)!, (byte) => parseInt(byte, 16)),
    "AES-GCM", false, ["encrypt", "decrypt"]);
}

function context(tenant: string, owner: string, provider: SetupProvider) {
  return encoder.encode(JSON.stringify(["basyrix-setup-v1", tenant, owner, provider]));
}

function encode(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}
function decode(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value), (byte) => byte.charCodeAt(0));
}

export async function saveSetupCredential(
  db: D1Database, secret: string | undefined, tenant: string, owner: string, provider: SetupProvider, value: string,
) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: context(tenant, owner, provider) },
    await vaultKey(secret), encoder.encode(value));
  await db.prepare(
    "INSERT INTO setup_credentials (tenant_id, owner, provider, envelope) VALUES (?, ?, ?, ?) " +
    "ON CONFLICT(tenant_id, owner, provider) DO UPDATE SET envelope = excluded.envelope",
  ).bind(tenant, owner, provider, JSON.stringify({ v: 1, iv: encode(iv), data: encode(new Uint8Array(data)) })).run();
}

export async function openSetupCredential(
  secret: string | undefined, tenant: string, owner: string, provider: SetupProvider, envelope: string,
): Promise<string> {
  const sealed = JSON.parse(envelope);
  if (sealed.v !== 1) throw new Error("Unknown setup credential envelope");
  return decoder.decode(await crypto.subtle.decrypt({
    name: "AES-GCM", iv: decode(sealed.iv), additionalData: context(tenant, owner, provider),
  }, await vaultKey(secret), decode(sealed.data)));
}
