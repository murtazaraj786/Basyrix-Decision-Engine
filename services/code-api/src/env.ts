import type { RateLimitEnv } from "../../shared/rate-limit";
export interface ServiceBinding {
  fetch(request: Request): Promise<Response>;
}

/** The parts of a container's Durable Object namespace that are used here (src/worker.ts). */
export interface SandboxNamespace {
  getByName(name: string): ServiceBinding & { destroy(): Promise<void>; useGithub?(scope: { tenant: string }): Promise<void> };
}

export interface Env extends RateLimitEnv {
  /** One container per builder session. Absent in local tests that do not need it. */
  SANDBOX?: SandboxNamespace;
  /** Cloudflare Code Mode: loads the throwaway Workers that run the model's scripts. Without it the builder has no <code>. */
  LOADER?: WorkerLoader;
  /** GitHub connections, scans, builder sessions, drafts and audit (src/store.ts). */
  CODE_DB: D1Database;
  AUTH_API: ServiceBinding;
  COUNCIL_API: ServiceBinding;
  /** 32 random bytes as hex; encrypts the GitHub App private keys at rest (src/vault.ts). */
  CODE_VAULT_KEY?: string;
}

export class ApiError extends Error {
  constructor(message: string, readonly status: 400 | 401 | 403 | 404 | 409 | 422 | 502 | 503 = 400) {
    super(message);
  }
}
