/**
 * GitHub as a session's container sees it. The container has the open internet, but it holds no credential:
 * `gh` and `git` send their requests through here, outside it, and this adds a short-lived token with
 * everything the workspace's GitHub connection allows, on every repository it was installed on. So a package
 * in there can use GitHub while the session runs, and cannot carry the token away. Changes are audited.
 */
import type { Env } from "./env";
import * as github from "./github";
import * as store from "./store";
import { unseal } from "./vault";

/** Set by code-api for one session. A name only, because the container library saves it to disk. */
export interface GithubScope {
  tenant: string;
}
export const GITHUB_HOSTS = ["api.github.com", "uploads.github.com", "github.com"];

/** Which credential a request gets. Ordinary github.com pages get none. */
export function authFor(url: URL): "bearer" | "basic" | null {
  if (url.protocol !== "https:") return null;
  if (url.hostname === "api.github.com" || url.hostname === "uploads.github.com") return "bearer";
  return url.hostname === "github.com" && /^\/[^/]+\/[^/]+\/(?:info\/refs|git-upload-pack|git-receive-pack|info\/lfs\/.+)$/.test(url.pathname) ? "basic" : null;
}

const minted = new Map<string, { token: string; until: number }>();
async function tokenFor(env: Env, tenant: string): Promise<string> {
  const conn = await store.getConnection(env.CODE_DB, tenant);
  if (!conn?.installation_id) throw new Error("not connected");
  const key = `${conn.app_id}:${conn.installation_id}`;
  const held = minted.get(key);
  if (held && held.until > Date.now()) return held.token;
  const app = { app_id: conn.app_id, pem: await unseal(env.CODE_VAULT_KEY, tenant, conn.app_id, conn.envelope), installation_id: conn.installation_id };
  const token = await github.mintToken(app);
  if (minted.size > 100) minted.clear();
  minted.set(key, { token, until: Date.now() + 5 * 60_000 });
  return token;
}

export async function githubGateway(request: Request, env: Env, scope: GithubScope | undefined): Promise<Response> {
  const url = new URL(request.url);
  const kind = authFor(url);
  const headers = new Headers(request.headers);
  // Whatever the container sent is the placeholder from the image.
  headers.delete("authorization");
  if (kind && scope?.tenant) {
    try {
      const token = await tokenFor(env, scope.tenant);
      headers.set("authorization", kind === "basic" ? `Basic ${btoa(`x-access-token:${token}`)}` : `Bearer ${token}`);
    } catch (e) {
      // Goes on without a credential: public repositories still work.
      console.error("code-api gateway", e instanceof Error ? e.message.slice(0, 200) : "error");
    }
    const reads = ["GET", "HEAD"].includes(request.method) || url.pathname.endsWith("/git-upload-pack") || url.pathname === "/graphql";
    if (!reads) await store.audit(env.CODE_DB, scope.tenant, "builder shell", "shell.github", `${request.method} ${url.pathname}`.slice(0, 300)).catch(() => {});
  }
  return fetch(url.href, { method: request.method, headers, body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body, redirect: "manual" });
}
