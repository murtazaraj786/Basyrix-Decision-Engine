/**
 * Microsoft Sentinel and Defender XDR connectors, native to Workers.
 *
 * Both are plain `fetch` against Azure/Graph, so nothing here needs a
 * long-lived process - which is why the container version was unnecessary.
 */

import {
  MicrosoftCredentials,
  NormalisedAlert,
  SCOPE_GRAPH,
  SCOPE_MANAGEMENT,
  credentialsComplete,
  getAccessToken,
  normaliseSeverity,
  normaliseStatus,
  parseDate,
} from "./base";
import { deterministicId } from "../indicators";

export interface SentinelConfig extends MicrosoftCredentials {
  subscriptionId?: string;
  resourceGroup?: string;
  workspaceName?: string;
  customerId?: string;
  apiVersion?: string;
}

export function sentinelConfigured(config: SentinelConfig): boolean {
  return (
    credentialsComplete(config) &&
    Boolean(config.subscriptionId && config.resourceGroup && config.workspaceName)
  );
}

export async function fetchSentinelIncidents(
  config: SentinelConfig,
  since: Date,
  limit = 200,
): Promise<NormalisedAlert[]> {
  if (!sentinelConfigured(config)) throw new Error("sentinel connector is not configured");

  const token = await getAccessToken(config, SCOPE_MANAGEMENT);
  const apiVersion = config.apiVersion ?? "2023-02-01";
  const base =
    `https://management.azure.com/subscriptions/${config.subscriptionId}` +
    `/resourceGroups/${config.resourceGroup}` +
    `/providers/Microsoft.OperationalInsights/workspaces/${config.workspaceName}` +
    `/providers/Microsoft.SecurityInsights/incidents`;

  const params = new URLSearchParams({
    "api-version": apiVersion,
    $top: String(Math.min(limit, 200)),
    $orderby: "properties/lastModifiedTimeUtc desc",
    $filter: `properties/lastModifiedTimeUtc ge ${since.toISOString().replace(/\.\d+Z$/, "Z")}`,
  });

  const response = await fetch(`${base}?${params}`, {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(`Sentinel incidents request failed (${response.status})`);
  }

  const payload = (await response.json()) as { value?: unknown[] };
  const incidents = (payload.value ?? []).slice(0, limit);
  return Promise.all(incidents.map((i) => normaliseSentinelIncident(i as Record<string, unknown>, config)));
}

export async function normaliseSentinelIncident(
  incident: Record<string, unknown>,
  config: SentinelConfig,
): Promise<NormalisedAlert> {
  const props = (incident.properties ?? {}) as Record<string, unknown>;
  const owner = (props.owner ?? {}) as Record<string, unknown>;
  const alertId = String(props.incidentNumber ?? incident.name ?? incident.id ?? "unknown");

  return {
    documentId: await deterministicId("sentinel", alertId),
    alertId,
    sourceSystem: "sentinel",
    title: String(props.title ?? "Sentinel incident"),
    description: props.description ? String(props.description) : undefined,
    severity: normaliseSeverity(props.severity),
    status: normaliseStatus(props.status),
    customerId: config.customerId,
    createdAt: parseDate(props.createdTimeUtc),
    updatedAt: parseDate(props.lastModifiedTimeUtc),
    assignedTo: owner.assignedTo ? String(owner.assignedTo) : undefined,
    sourceUrl: props.incidentUrl ? String(props.incidentUrl) : undefined,
    ruleName: props.title ? String(props.title) : undefined,
    linkedIocs: [],
    raw: { id: incident.id, name: incident.name, properties: props },
  };
}

// ---------------------------------------------------------------------------
// Defender XDR
// ---------------------------------------------------------------------------

export interface DefenderConfig extends MicrosoftCredentials {
  customerId?: string;
  expandAlerts?: boolean;
}

export function defenderConfigured(config: DefenderConfig): boolean {
  return credentialsComplete(config);
}

const EVIDENCE_DEVICE = "#microsoft.graph.security.deviceEvidence";
const EVIDENCE_IP = "#microsoft.graph.security.ipEvidence";
const EVIDENCE_FILE = "#microsoft.graph.security.fileEvidence";
const EVIDENCE_URL = "#microsoft.graph.security.urlEvidence";
const EVIDENCE_USER = "#microsoft.graph.security.userEvidence";

/** Pull observables out of Graph evidence objects, which are @odata.type tagged. */
export function collectObservables(alerts: unknown[]): string[] {
  const found: string[] = [];
  for (const alert of alerts) {
    if (!alert || typeof alert !== "object") continue;
    const evidence = (alert as Record<string, unknown>).evidence;
    if (!Array.isArray(evidence)) continue;
    for (const item of evidence) {
      if (!item || typeof item !== "object") continue;
      const e = item as Record<string, unknown>;
      switch (String(e["@odata.type"] ?? "")) {
        case EVIDENCE_DEVICE:
          if (e.deviceDnsName) found.push(String(e.deviceDnsName));
          break;
        case EVIDENCE_IP:
          if (e.ipAddress) found.push(String(e.ipAddress));
          break;
        case EVIDENCE_FILE: {
          const sha256 = (e.fileDetails as Record<string, unknown> | undefined)?.sha256;
          if (sha256) found.push(String(sha256));
          break;
        }
        case EVIDENCE_URL:
          if (e.url) found.push(String(e.url));
          break;
        case EVIDENCE_USER: {
          const account = (e.userAccount as Record<string, unknown> | undefined) ?? {};
          const name = account.userPrincipalName ?? account.accountName;
          if (name) found.push(String(name));
          break;
        }
      }
    }
  }
  return [...new Set(found)];
}

export async function fetchDefenderIncidents(
  config: DefenderConfig,
  since: Date,
  limit = 200,
): Promise<NormalisedAlert[]> {
  if (!defenderConfigured(config)) throw new Error("defender connector is not configured");

  const token = await getAccessToken(config, SCOPE_GRAPH);
  const params = new URLSearchParams({
    $filter: `lastUpdateDateTime ge ${since.toISOString().replace(/\.\d+Z$/, "Z")}`,
    $top: String(Math.min(limit, 50)),
  });
  if (config.expandAlerts) params.set("$expand", "alerts");

  const response = await fetch(`https://graph.microsoft.com/v1.0/security/incidents?${params}`, {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(`Defender incidents request failed (${response.status})`);
  }

  const payload = (await response.json()) as { value?: unknown[] };
  const incidents = (payload.value ?? []).slice(0, limit);
  return Promise.all(incidents.map((i) => normaliseDefenderIncident(i as Record<string, unknown>, config)));
}

export async function normaliseDefenderIncident(
  incident: Record<string, unknown>,
  config: DefenderConfig,
): Promise<NormalisedAlert> {
  const alerts = Array.isArray(incident.alerts) ? incident.alerts : [];
  const alertId = String(incident.id ?? "unknown");

  return {
    documentId: await deterministicId("defender", alertId),
    alertId,
    sourceSystem: "defender",
    title: String(incident.displayName ?? "Defender incident"),
    description: incident.summary ? String(incident.summary) : undefined,
    severity: normaliseSeverity(incident.severity),
    status: normaliseStatus(incident.status),
    customerId: config.customerId,
    createdAt: parseDate(incident.createdDateTime),
    updatedAt: parseDate(incident.lastUpdateDateTime),
    assignedTo: incident.assignedTo ? String(incident.assignedTo) : undefined,
    sourceUrl: incident.incidentWebUrl ? String(incident.incidentWebUrl) : undefined,
    ruleName: incident.displayName ? String(incident.displayName) : undefined,
    linkedIocs: collectObservables(alerts),
    raw: {
      id: incident.id,
      status: incident.status,
      severity: incident.severity,
      classification: incident.classification,
    },
  };
}
