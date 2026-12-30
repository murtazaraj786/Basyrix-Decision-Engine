/**
 * Body schemas for the ingest and indicator routes. Ingest comes from feeds, so its strings are
 * bounded and well-formed but not stripped of control bytes (see logText): a raw log line with an ESC
 * in it is data, and rejecting it would silently drop a detection. The identifiers the store cannot
 * work without are required, which turns what used to be a database error into a 400.
 */
import { json, list, logText, num, obj, required, str, text } from "../../shared/validate";

const id = (max = 500) => required(logText(max));

export const DASHBOARD_EVENT = obj({
  event_id: id(),
  tenant_id: logText(200),
  timestamp: logText(100),
  customer_id: logText(200),
  category: logText(200),
  title: logText(2_000),
  severity: logText(50),
  confidence: num(),
  source_systems: list(logText(200), 200),
  status: logText(100),
  summary: logText(50_000),
  linked_records: json(500_000),
});

export const WORKFLOW_RESULT = obj({
  id: id(),
  tenant_id: logText(200),
  correlation_id: logText(200),
  workflow_name: logText(500),
  source_event_id: logText(500),
  status: logText(100),
  started_at: logText(100),
  completed_at: logText(100),
  decisions: list(json(100_000), 500),
  actions_taken: list(json(100_000), 500),
  errors: list(logText(10_000), 200),
  ticket_id: logText(200),
  dashboard_event_id: logText(500),
});

/** A feed indicator (MISP ingest). */
export const INDICATOR_INGEST = obj({
  id: id(),
  tenant_id: logText(200),
  value: logText(4_000),
  indicator_type: logText(100),
  threat_level: logText(50),
  confidence: num(),
  source: logText(500),
  feed_source: logText(500),
  region: logText(200),
  first_seen: logText(100),
  last_seen: logText(100),
  ingested_at: logText(100),
});

/** An indicator typed in by an analyst: no feed excuse, so ordinary strict strings. */
export const INDICATOR_CUSTOM = obj({
  value: str(2_000),
  indicator_type: str(100),
  threat_level: str(50),
  confidence: num({ min: 0, max: 1 }),
  region: str(200),
  note: text(10_000),
});
