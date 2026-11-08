// Family Shield tables. A separate module so store.ts can include them without importing family.ts
// (which imports store.ts).
export const FAMILY_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS family_circles (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS family_circles_owner ON family_circles (owner)`,
  `CREATE TABLE IF NOT EXISTS family_members (
     id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, subject TEXT NOT NULL, display_name TEXT NOT NULL,
     role TEXT NOT NULL, sharing INTEGER NOT NULL DEFAULT 0, sharing_until TEXT,
     share_protection INTEGER NOT NULL DEFAULT 0, joined_at TEXT NOT NULL,
     UNIQUE (circle_id, subject))`,
  `CREATE INDEX IF NOT EXISTS family_members_subject ON family_members (subject)`,
  `CREATE TABLE IF NOT EXISTS family_invites (code_hash TEXT PRIMARY KEY, circle_id TEXT NOT NULL, created_by TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS family_locations (subject TEXT PRIMARY KEY, lat REAL NOT NULL, lon REAL NOT NULL, accuracy REAL, battery INTEGER, recorded_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS family_places (id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, radius_m INTEGER NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS family_place_state (place_id TEXT NOT NULL, subject TEXT NOT NULL, inside INTEGER NOT NULL, PRIMARY KEY (place_id, subject))`,
  `CREATE TABLE IF NOT EXISTS family_events (
     id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, subject TEXT NOT NULL, who TEXT NOT NULL, kind TEXT NOT NULL,
     place_id TEXT, detail TEXT, lat REAL, lon REAL, created_at TEXT NOT NULL, ack_by TEXT)`,
  `CREATE INDEX IF NOT EXISTS family_events_circle ON family_events (circle_id, created_at)`,
];
