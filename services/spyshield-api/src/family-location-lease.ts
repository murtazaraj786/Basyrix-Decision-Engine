// Unwired foundation: no routes, configuration, or automatic migration import this module.
// sessionKey MUST be an existing server-derived, stable identifier for the validated
// session (never a cookie, bearer token, client-supplied value or account ID).
export const LEASE_SCHEMA = `CREATE TABLE IF NOT EXISTS family_location_leases (
  id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, member_id TEXT NOT NULL,
  subject TEXT NOT NULL, session_key TEXT NOT NULL,
  expires_ms INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
  lat REAL, lon REAL, recorded_ms INTEGER, accuracy_m REAL, captured_ms INTEGER, UNIQUE (circle_id, member_id)
)`;
const currentMember = `EXISTS (SELECT 1 FROM family_members m JOIN family_circles c
  ON c.id = m.circle_id WHERE m.id = family_location_leases.member_id
  AND m.circle_id = family_location_leases.circle_id AND m.subject = family_location_leases.subject)`;

export const LEASE_SQL = {
  start: `INSERT INTO family_location_leases (id, circle_id, member_id, subject, session_key, expires_ms)
    SELECT ?1, m.circle_id, m.id, m.subject, ?4, ?5 FROM family_members m
    JOIN family_circles c ON c.id = m.circle_id WHERE m.circle_id = ?2 AND m.subject = ?3
    AND ?5 > ?6 AND ?5 - ?6 <= 300000
    ON CONFLICT(circle_id, member_id) DO UPDATE SET id = excluded.id,
      session_key = excluded.session_key, expires_ms = excluded.expires_ms,
      revoked = 0, lat = NULL, lon = NULL, recorded_ms = NULL, accuracy_m = NULL, captured_ms = NULL`,
  write: `UPDATE family_location_leases SET lat = ?5, lon = ?6, recorded_ms = ?4
    WHERE id = ?1 AND subject = ?2 AND session_key = ?3 AND revoked = 0
    AND expires_ms > ?4 AND ?5 BETWEEN -90 AND 90 AND ?6 BETWEEN -180 AND 180
    AND ${currentMember}`,
  read: `SELECT lat, lon, recorded_ms FROM family_location_leases
    WHERE id = ?1 AND circle_id = ?2 AND expires_ms > ?4 AND revoked = 0
    AND recorded_ms IS NOT NULL AND ${currentMember}
    AND EXISTS (SELECT 1 FROM family_members v WHERE v.circle_id = ?2 AND v.subject = ?3)`,
  stop: `UPDATE family_location_leases SET revoked = 1, lat = NULL, lon = NULL, recorded_ms = NULL, accuracy_m = NULL, captured_ms = NULL
    WHERE id = ?1 AND subject = ?2 AND session_key = ?3`,
  writeFix: `UPDATE family_location_leases SET lat = ?6, lon = ?7,
    accuracy_m = ?8, captured_ms = ?9, recorded_ms = ?5
    WHERE id = ?1 AND circle_id = ?2 AND subject = ?3 AND session_key = ?4
    AND revoked = 0 AND expires_ms > ?5 AND ${currentMember}
    AND ?6 BETWEEN -90 AND 90 AND ?7 BETWEEN -180 AND 180 AND ?8 BETWEEN 0 AND 10000
    AND ?9 > ?5 - 60000 AND ?9 <= ?5
    AND (captured_ms IS NULL OR captured_ms < ?9)`,
  readFix: `SELECT lat, lon, accuracy_m AS accuracyMeters, captured_ms AS capturedAtMs,
    recorded_ms AS receivedAtMs, expires_ms AS expiresAtMs FROM family_location_leases
    WHERE id = ?1 AND circle_id = ?2 AND expires_ms > ?4 AND revoked = 0
    AND captured_ms > ?4 - 60000 AND ${currentMember}
    AND EXISTS (SELECT 1 FROM family_members v WHERE v.circle_id = ?2 AND v.subject = ?3)`,
  snapshot: `SELECT sender.id AS memberId, sender.display_name AS displayName,
    point.lat, point.lon, point.accuracy_m AS accuracyMeters,
    point.captured_ms AS capturedAtMs, point.recorded_ms AS receivedAtMs,
    point.expires_ms AS expiresAtMs
    FROM family_members viewer JOIN family_circles c ON c.id = viewer.circle_id
    LEFT JOIN (family_location_leases point JOIN family_members sender
      ON sender.id = point.member_id AND sender.circle_id = point.circle_id
      AND sender.subject = point.subject)
    ON point.circle_id = viewer.circle_id AND point.revoked = 0
      AND point.expires_ms > ?3 AND point.captured_ms > ?3 - 60000
    WHERE viewer.circle_id = ?1 AND viewer.subject = ?2
    ORDER BY sender.id`,
  stopFix: `UPDATE family_location_leases SET revoked = 1, lat = NULL, lon = NULL,
    accuracy_m = NULL, captured_ms = NULL, recorded_ms = NULL
    WHERE id = ?1 AND circle_id = ?2 AND subject = ?3 AND session_key = ?4`,
  purge: `DELETE FROM family_location_leases WHERE expires_ms <= ?1 OR revoked = 1 OR NOT ${currentMember}`,
} as const;

// These predicates are evaluated in the SAME D1 statement as the mutation/read.
const signedIn = (sid: string, subject: string) => `EXISTS (SELECT 1 FROM sessions s
  JOIN users u ON u.id = s.user_id AND u.tenant_id = s.tenant_id
  WHERE s.id = ${sid} AND s.user_id = ${subject} AND s.revoked_at IS NULL
  AND u.status = 'active' AND julianday(s.expires_at) > julianday('now'))`;
export const STAGING_LEASE_SQL: Record<keyof typeof LEASE_SQL, string> = {
  ...LEASE_SQL,
  start: LEASE_SQL.start.replace("ON CONFLICT", `AND ${signedIn("?4", "?3")} ON CONFLICT`),
  writeFix: LEASE_SQL.writeFix + ` AND ${signedIn("?4", "?3")}`,
  readFix: LEASE_SQL.readFix + ` AND ${signedIn("session_key", "family_location_leases.subject")}
    AND ${signedIn("?5", "?3")}`,
  snapshot: LEASE_SQL.snapshot.replace("WHERE viewer.circle_id", `AND ${signedIn("point.session_key", "point.subject")}
    WHERE ${signedIn("?4", "?2")} AND viewer.circle_id`),
  stopFix: LEASE_SQL.stopFix + ` AND ${signedIn("?4", "?3")}`,
  purge: LEASE_SQL.purge + ` OR NOT ${signedIn("session_key", "family_location_leases.subject")}`,
};

type Session = Readonly<{ subject: string; sessionKey: string }>;
export class FamilyLocationLeases {
  private readonly db: D1Database;
  private readonly sql: Record<keyof typeof LEASE_SQL, string>;
  constructor(db: D1Database, sql: Record<keyof typeof LEASE_SQL, string> = LEASE_SQL) { this.db = db; this.sql = sql; }
  async start(actor: Session, circle: string, explicitConsent: boolean, durationMs: number) {
    if (!explicitConsent || !actor.sessionKey || !Number.isInteger(durationMs) ||
        durationMs < 1 || durationMs > 300000) return null;
    const id = crypto.randomUUID(), now = Date.now();
    const result = await this.db.prepare(this.sql.start)
      .bind(id, circle, actor.subject, actor.sessionKey, now + durationMs, now).run();
    return result.meta.changes === 1 ? { id, expiresMs: now + durationMs } : null;
  }
  async write(actor: Session, id: string, lat: number, lon: number) {
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return false;
    const result = await this.db.prepare(LEASE_SQL.write)
      .bind(id, actor.subject, actor.sessionKey, Date.now(), lat, lon).run();
    return result.meta.changes === 1;
  }
  read(actor: Session, id: string, circle: string) {
    return this.db.prepare(LEASE_SQL.read).bind(id, circle, actor.subject, Date.now())
      .first<{ lat: number; lon: number; recorded_ms: number }>();
  }
  async stop(actor: Session, id: string) {
    const result = await this.db.prepare(LEASE_SQL.stop).bind(id, actor.subject, actor.sessionKey).run();
    return result.meta.changes === 1;
  }
}
