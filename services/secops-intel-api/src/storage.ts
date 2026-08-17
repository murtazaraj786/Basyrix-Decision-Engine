/**
 * Storage sinks.
 *
 * D1 is the native store: indicators and connector alerts are a bounded,
 * updatable set, which is exactly what a relational store is for. Elastic is
 * an optional second sink for estates that already run a cluster and want the
 * Security app's detection engine on top.
 *
 * Neither sink is required to be present. With both configured, D1 is
 * authoritative for the API and Elastic gets a mirror.
 */

import type { IndicatorRecord } from "./indicators";
import type { NormalisedAlert } from "./connectors/base";

export interface SinkResult {
  written: number;
  errors: string[];
}

// ---------------------------------------------------------------------------
// D1
// ---------------------------------------------------------------------------

/** D1 caps how many bound parameters one statement can carry. */
const D1_BATCH = 50;

export async function writeIndicatorsToD1(db: D1Database, records: IndicatorRecord[]): Promise<SinkResult> {
  const result: SinkResult = { written: 0, errors: [] };
  if (!records.length) return result;

  const statement = db.prepare(
    `INSERT INTO indicators (
       id, indicator_type, value, threat_level, confidence, provider, feed_source,
       description, reference, first_seen, last_seen, expires_at, tags, ecs
     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
     ON CONFLICT(id) DO UPDATE SET
       last_seen = excluded.last_seen,
       expires_at = excluded.expires_at,
       threat_level = excluded.threat_level,
       description = COALESCE(excluded.description, indicators.description),
       ecs = excluded.ecs,
       sightings = indicators.sightings + 1`,
  );

  for (let i = 0; i < records.length; i += D1_BATCH) {
    const chunk = records.slice(i, i + D1_BATCH);
    try {
      await db.batch(
        chunk.map((r) =>
          statement.bind(
            r.id,
            r.indicatorType,
            r.value,
            r.threatLevel,
            r.confidence,
            r.provider,
            r.feedSource,
            r.description ?? null,
            r.reference ?? null,
            r.firstSeen,
            r.lastSeen,
            r.expiresAt,
            JSON.stringify(r.tags),
            JSON.stringify(r.ecs),
          ),
        ),
      );
      result.written += chunk.length;
    } catch (error) {
      if (result.errors.length < 5) result.errors.push(String(error).slice(0, 300));
    }
  }
  return result;
}

export async function expireIndicatorsInD1(db: D1Database, now = new Date()): Promise<number> {
  const res = await db.prepare("DELETE FROM indicators WHERE expires_at < ?1").bind(now.toISOString()).run();
  return res.meta?.changes ?? 0;
}

export async function writeAlertsToD1(db: D1Database, alerts: NormalisedAlert[]): Promise<SinkResult> {
  const result: SinkResult = { written: 0, errors: [] };
  if (!alerts.length) return result;

  const statement = db.prepare(
    `INSERT INTO alerts (
       id, alert_id, source_system, title, description, severity, status, customer_id,
       created_at, updated_at, assigned_to, source_url, rule_name, linked_iocs, raw
     ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
     ON CONFLICT(id) DO UPDATE SET
       status = excluded.status,
       severity = excluded.severity,
       updated_at = excluded.updated_at,
       assigned_to = excluded.assigned_to,
       linked_iocs = excluded.linked_iocs,
       raw = excluded.raw`,
  );

  for (let i = 0; i < alerts.length; i += D1_BATCH) {
    const chunk = alerts.slice(i, i + D1_BATCH);
    try {
      await db.batch(
        chunk.map((a) =>
          statement.bind(
            a.documentId,
            a.alertId,
            a.sourceSystem,
            a.title,
            a.description ?? null,
            a.severity,
            a.status,
            a.customerId ?? null,
            a.createdAt ?? null,
            a.updatedAt ?? null,
            a.assignedTo ?? null,
            a.sourceUrl ?? null,
            a.ruleName ?? null,
            JSON.stringify(a.linkedIocs),
            JSON.stringify(a.raw ?? {}),
          ),
        ),
      );
      result.written += chunk.length;
    } catch (error) {
      if (result.errors.length < 5) result.errors.push(String(error).slice(0, 300));
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Elasticsearch (optional mirror)
// ---------------------------------------------------------------------------

export interface ElasticConfig {
  url?: string;
  apiKey?: string;
}

export function elasticConfigured(config: ElasticConfig): boolean {
  return Boolean(config.url && config.apiKey);
}

/**
 * Bulk-index ECS documents. Dates are already ISO-8601 strings by the time
 * they get here - the Python implementation shipped a bug where datetimes were
 * serialised with a space separator, which Elasticsearch's `date` type rejects.
 */
export async function bulkIndexToElastic(
  config: ElasticConfig,
  index: string,
  documents: Array<{ id: string; source: Record<string, unknown> }>,
): Promise<SinkResult> {
  const result: SinkResult = { written: 0, errors: [] };
  if (!elasticConfigured(config) || !documents.length) return result;

  const lines: string[] = [];
  for (const doc of documents) {
    lines.push(JSON.stringify({ index: { _index: index, _id: doc.id } }));
    lines.push(JSON.stringify(doc.source));
  }

  const response = await fetch(`${config.url!.replace(/\/$/, "")}/_bulk`, {
    method: "POST",
    headers: {
      "content-type": "application/x-ndjson",
      authorization: `ApiKey ${config.apiKey}`,
    },
    body: `${lines.join("\n")}\n`,
  });

  if (!response.ok) {
    result.errors.push(`elastic bulk ${response.status}: ${(await response.text()).slice(0, 300)}`);
    return result;
  }

  const payload = (await response.json()) as { items?: Array<Record<string, { error?: unknown }>> };
  for (const item of payload.items ?? []) {
    const outcome = item.index ?? item.create;
    if (outcome?.error) {
      if (result.errors.length < 5) result.errors.push(JSON.stringify(outcome.error).slice(0, 300));
    } else {
      result.written += 1;
    }
  }
  return result;
}
