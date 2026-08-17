-- Basyrix SecOps Intel — D1 schema.
--
-- Indicators and alerts are a bounded, updatable set, which is what a
-- relational store is for. Deterministic ids (sha256 of type|value|feed and
-- source|alert_id) make repeated feed pulls and incident updates upserts
-- rather than duplicates.

CREATE TABLE IF NOT EXISTS indicators (
  id             TEXT PRIMARY KEY,
  indicator_type TEXT NOT NULL,
  value          TEXT NOT NULL,
  threat_level   TEXT NOT NULL,
  confidence     TEXT NOT NULL,
  provider       TEXT NOT NULL,
  feed_source    TEXT NOT NULL,
  description    TEXT,
  reference      TEXT,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL,
  expires_at     TEXT NOT NULL,
  sightings      INTEGER NOT NULL DEFAULT 1,
  tags           TEXT NOT NULL DEFAULT '[]',
  ecs            TEXT NOT NULL DEFAULT '{}'
);

-- Lookups are "is this value known bad?" and "what is expired?".
CREATE INDEX IF NOT EXISTS idx_indicators_value      ON indicators(value);
CREATE INDEX IF NOT EXISTS idx_indicators_expires    ON indicators(expires_at);
CREATE INDEX IF NOT EXISTS idx_indicators_type       ON indicators(indicator_type);
CREATE INDEX IF NOT EXISTS idx_indicators_feed       ON indicators(feed_source);

CREATE TABLE IF NOT EXISTS alerts (
  id            TEXT PRIMARY KEY,
  alert_id      TEXT NOT NULL,
  source_system TEXT NOT NULL,
  title         TEXT NOT NULL,
  description   TEXT,
  severity      TEXT NOT NULL,
  status        TEXT NOT NULL,
  customer_id   TEXT,
  created_at    TEXT,
  updated_at    TEXT,
  assigned_to   TEXT,
  source_url    TEXT,
  rule_name     TEXT,
  linked_iocs   TEXT NOT NULL DEFAULT '[]',
  raw           TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_alerts_updated  ON alerts(updated_at);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source   ON alerts(source_system);
