/**
 * Live-telemetry correlation: given a leaked-credential finding tied to a
 * monitored employee, checks that user's recent Microsoft Entra ID sign-in
 * activity for risk signals — the "leaked Azure credential → recent Azure
 * sign-in → impossible travel → high-risk alert" chain from
 * spec/03-threatops-engine.md §6, the fuller multi-hop correlation the
 * MVP's matchAssets() explicitly does not attempt.
 *
 * Two-tier detection:
 *  1. Trust Microsoft Entra's own risk detection first (`riskEventTypes_v2`
 *     on the signIn resource — `unlikelyTravel`, `leakedCredentials`,
 *     `anonymizedIPAddress`, `maliciousIPAddress`, etc.) when available.
 *     This requires an Entra ID P2 license; without it, `riskDetail` comes
 *     back `hidden` per Microsoft's documented behavior.
 *  2. Fall back to a first-party geo-velocity check (haversine distance
 *     between consecutive sign-ins' coordinates vs elapsed time, flagged if
 *     the implied speed exceeds plausible commercial-flight speed) when P2
 *     signals aren't available — a real, if simpler, implementation of the
 *     same "impossible travel" concept.
 *
 * Requires `AZURE_GRAPH_TENANT_ID` / `AZURE_GRAPH_CLIENT_ID` /
 * `AZURE_GRAPH_CLIENT_SECRET` (an app registration with `AuditLog.Read.All`
 * application permission) — deliberately separate from the
 * `AZURE_FOUNDRY_*` vars engine.ts already defines, which authenticate to
 * Azure AI Foundry for LLM reasoning, an unrelated system. Documented no-op
 * without them, same posture as every other connector.
 */
import type { Env } from "../env";

const MAX_PLAUSIBLE_KMH = 900; // commercial flight cruising speed; faster than this between two sign-ins is "impossible"
const IMPOSSIBLE_TRAVEL_RISK_TYPES = ["unlikelyTravel", "leakedCredentials", "anonymizedIPAddress", "maliciousIPAddress"];

export interface SignInRecord {
  id: string;
  createdDateTime: string;
  ipAddress: string;
  riskDetail?: string;
  riskEventTypes_v2?: string[];
  location?: { city?: string; countryOrRegion?: string; geoCoordinates?: { latitude?: number; longitude?: number } };
}

export interface CorrelationResult {
  checked: boolean;
  reason?: string;
  signins_reviewed: number;
  risk_signals_detected: string[];
  impossible_travel_detected: boolean;
  detection_tier: "entra_native_risk_detection" | "geo_velocity_fallback" | "none";
  matched_signin_ids: string[];
}

async function getGraphToken(env: Env): Promise<string> {
  const res = await fetch(`https://login.microsoftonline.com/${env.AZURE_GRAPH_TENANT_ID}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.AZURE_GRAPH_CLIENT_ID!,
      client_secret: env.AZURE_GRAPH_CLIENT_SECRET!,
      scope: "https://graph.microsoft.com/.default",
      grant_type: "client_credentials",
    }),
  });
  if (!res.ok) throw new Error(`Graph token request failed: HTTP ${res.status}`);
  const payload = (await res.json()) as { access_token?: string };
  if (!payload.access_token) throw new Error("Graph token response had no access_token");
  return payload.access_token;
}

async function getRecentSignIns(token: string, userPrincipalName: string, sinceIso: string): Promise<SignInRecord[]> {
  const filter = `userPrincipalName eq '${userPrincipalName.replace(/'/g, "''")}' and createdDateTime ge ${sinceIso}`;
  const res = await fetch(`https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=${encodeURIComponent(filter)}&$top=50&$orderby=createdDateTime asc`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`Sign-in log query failed: HTTP ${res.status}`);
  const payload = (await res.json()) as { value?: SignInRecord[] };
  return payload.value ?? [];
}

function haversineKm(a: { lat: number; lon: number }, b: { lat: number; lon: number }): number {
  const R = 6371;
  const dLat = ((b.lat - a.lat) * Math.PI) / 180;
  const dLon = ((b.lon - a.lon) * Math.PI) / 180;
  const lat1 = (a.lat * Math.PI) / 180;
  const lat2 = (b.lat * Math.PI) / 180;
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}

function geoVelocityFlags(signIns: SignInRecord[]): string[] {
  const withCoords = signIns
    .filter((s) => s.location?.geoCoordinates?.latitude !== undefined && s.location?.geoCoordinates?.longitude !== undefined)
    .sort((a, b) => Date.parse(a.createdDateTime) - Date.parse(b.createdDateTime));

  const flagged: string[] = [];
  for (let i = 1; i < withCoords.length; i++) {
    const prev = withCoords[i - 1];
    const curr = withCoords[i];
    const distanceKm = haversineKm(
      { lat: prev.location!.geoCoordinates!.latitude!, lon: prev.location!.geoCoordinates!.longitude! },
      { lat: curr.location!.geoCoordinates!.latitude!, lon: curr.location!.geoCoordinates!.longitude! }
    );
    const hoursElapsed = (Date.parse(curr.createdDateTime) - Date.parse(prev.createdDateTime)) / 3_600_000;
    if (hoursElapsed <= 0) continue;
    if (distanceKm / hoursElapsed > MAX_PLAUSIBLE_KMH) flagged.push(curr.id);
  }
  return flagged;
}

/** Checks a monitored employee's recent Entra ID sign-ins for risk signals following a leaked-
 * credential finding. `sinceIso` should be the finding's discovery time (or earlier) so the check
 * covers sign-ins that happened after the credential was known to be exposed. */
export async function correlateLeakedCredential(env: Env, userPrincipalName: string, sinceIso: string): Promise<CorrelationResult> {
  const empty: Omit<CorrelationResult, "checked" | "reason"> = {
    signins_reviewed: 0,
    risk_signals_detected: [],
    impossible_travel_detected: false,
    detection_tier: "none",
    matched_signin_ids: [],
  };
  if (!env.AZURE_GRAPH_TENANT_ID || !env.AZURE_GRAPH_CLIENT_ID || !env.AZURE_GRAPH_CLIENT_SECRET) {
    return { checked: false, reason: "AZURE_GRAPH_TENANT_ID/CLIENT_ID/CLIENT_SECRET not configured", ...empty };
  }

  const token = await getGraphToken(env);
  const signIns = await getRecentSignIns(token, userPrincipalName, sinceIso);

  const nativeRiskHits = signIns.filter((s) => (s.riskEventTypes_v2 ?? []).some((t) => IMPOSSIBLE_TRAVEL_RISK_TYPES.includes(t)));
  if (nativeRiskHits.length > 0) {
    const riskTypes = [...new Set(nativeRiskHits.flatMap((s) => s.riskEventTypes_v2 ?? []))];
    return {
      checked: true,
      signins_reviewed: signIns.length,
      risk_signals_detected: riskTypes,
      impossible_travel_detected: riskTypes.includes("unlikelyTravel"),
      detection_tier: "entra_native_risk_detection",
      matched_signin_ids: nativeRiskHits.map((s) => s.id),
    };
  }

  // No native risk signals -- either genuinely clean, or riskDetail is "hidden" (no P2 license).
  // Either way, run the geo-velocity fallback so a non-P2 tenant still gets a real check.
  const flaggedIds = geoVelocityFlags(signIns);
  return {
    checked: true,
    signins_reviewed: signIns.length,
    risk_signals_detected: flaggedIds.length > 0 ? ["geo_velocity_anomaly"] : [],
    impossible_travel_detected: flaggedIds.length > 0,
    detection_tier: "geo_velocity_fallback",
    matched_signin_ids: flaggedIds,
  };
}
