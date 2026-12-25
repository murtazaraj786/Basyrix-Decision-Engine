export interface ServiceBinding {
  fetch(request: Request): Promise<Response>;
}

export interface Env {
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
