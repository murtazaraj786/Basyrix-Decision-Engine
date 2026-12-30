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
  // Recipient consent migration. The trigger on the unique marker makes the reset one-time and atomic.
  `CREATE TABLE IF NOT EXISTS family_location_epochs (circle_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS family_location_migrations (id TEXT PRIMARY KEY)`,
  `CREATE TRIGGER IF NOT EXISTS family_location_initial_freeze AFTER INSERT ON family_location_migrations WHEN NEW.id='recipient-consent-v1' BEGIN UPDATE family_members SET sharing=0,sharing_until=NULL; END`,
  `INSERT OR IGNORE INTO family_location_epochs(circle_id,epoch) SELECT id,0 FROM family_circles`,
  `CREATE TRIGGER IF NOT EXISTS family_location_epoch_join AFTER INSERT ON family_members BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(NEW.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id=NEW.circle_id; END`,
  `CREATE TRIGGER IF NOT EXISTS family_location_epoch_leave AFTER DELETE ON family_members BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(OLD.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id=OLD.circle_id; END`,
  `CREATE TRIGGER IF NOT EXISTS family_location_epoch_identity AFTER UPDATE OF id,circle_id,subject,display_name,role ON family_members WHEN OLD.id IS NOT NEW.id OR OLD.circle_id IS NOT NEW.circle_id OR OLD.subject IS NOT NEW.subject OR OLD.display_name IS NOT NEW.display_name OR OLD.role IS NOT NEW.role BEGIN INSERT INTO family_location_epochs(circle_id,epoch) VALUES(OLD.circle_id,1) ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; INSERT INTO family_location_epochs(circle_id,epoch) SELECT NEW.circle_id,1 WHERE NEW.circle_id<>OLD.circle_id ON CONFLICT(circle_id) DO UPDATE SET epoch=epoch+1; UPDATE family_members SET sharing=0,sharing_until=NULL WHERE circle_id IN (OLD.circle_id,NEW.circle_id); END`,
  `CREATE TRIGGER IF NOT EXISTS family_location_epoch_remove_circle AFTER DELETE ON family_circles BEGIN DELETE FROM family_location_epochs WHERE circle_id=OLD.id; END`,
  `INSERT OR IGNORE INTO family_location_migrations(id) VALUES('recipient-consent-v1')`,
];
