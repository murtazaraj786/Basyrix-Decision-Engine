/**
 * Shared connector contract.
 *
 * Every upstream platform normalises into one alert shape so the API,
 * detection logic and UI see a single model regardless of source.
 */

export interface NormalisedAlert {
  /** Deterministic sha256(source|alertId) - incident updates land in place. */
  documentId: string;
  alertId: string;
  sourceSystem: string;
  title: string;
  description?: string;
  severity: "informational" | "low" | "medium" | "high" | "critical";
  status: string;
  customerId?: string;
  createdAt?: string;
  updatedAt?: string;
  assignedTo?: string;
  sourceUrl?: string;
  ruleName?: string;
  linkedIocs: string[];
  raw?: Record<string, unknown>;
}

const SEVERITY_ALIASES: Record<string, NormalisedAlert["severity"]> = {
  informational: "informational",
  info: "informational",
  unknown: "informational",
  none: "informational",
  low: "low",
  medium: "medium",
  moderate: "medium",
  warning: "medium",
  high: "high",
  important: "high",
  error: "high",
  critical: "critical",
  severe: "critical",
};

const STATUS_ALIASES: Record<string, string> = {
  new: "new",
  active: "active",
  inprogress: "active",
  in_progress: "active",
  investigating: "active",
  resolved: "resolved",
  closed: "closed",
  redirected: "closed",
  falsepositive: "false_positive",
  false_positive: "false_positive",
  truepositive: "resolved",
};

export function normaliseSeverity(raw: unknown): NormalisedAlert["severity"] {
  if (raw === null || raw === undefined) return "medium";
  return SEVERITY_ALIASES[String(raw).trim().toLowerCase().replace(/\s+/g, "")] ?? "medium";
}

export function normaliseStatus(raw: unknown): string {
  if (raw === null || raw === undefined) return "new";
  const key = String(raw).trim().toLowerCase().replace(/[\s-]+/g, "_");
  return STATUS_ALIASES[key] ?? key ?? "new";
}

/** Graph returns up to 7 fractional-second digits, which Date.parse handles. */
export function parseDate(raw: unknown): string | undefined {
  if (!raw) return undefined;
  const parsed = Date.parse(String(raw));
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
}

export interface MicrosoftCredentials {
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
}

export const SCOPE_MANAGEMENT = "https://management.azure.com/.default";
export const SCOPE_GRAPH = "https://graph.microsoft.com/.default";

export function credentialsComplete(creds: MicrosoftCredentials): boolean {
  return Boolean(creds.tenantId && creds.clientId && creds.clientSecret);
}

/**
 * Entra ID client-credentials token.
 *
 * No caching: a Worker invocation is short-lived and cron runs are 15+ minutes
 * apart, so an in-process cache would almost never hit. Caching belongs in KV
 * if token request volume ever becomes a concern.
 */
export async function getAccessToken(creds: MicrosoftCredentials, scope: string): Promise<string> {
  if (!credentialsComplete(creds)) throw new Error("Entra ID credentials are incomplete");

  const response = await fetch(`https://login.microsoftonline.com/${creds.tenantId}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: creds.clientId!,
      client_secret: creds.clientSecret!,
      scope,
    }),
  });

  if (!response.ok) {
    throw new Error(`Entra ID rejected the token request (${response.status})`);
  }
  const payload = (await response.json()) as { access_token?: string };
  if (!payload.access_token) throw new Error("Entra ID response contained no access token");
  return payload.access_token;
}
