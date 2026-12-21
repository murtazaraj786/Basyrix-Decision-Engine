// Unwired foundation: no routes, configuration, or automatic migration import this module.
// sessionKey MUST be an existing server-derived, stable identifier for the validated
// session (never a cookie, bearer token, client-supplied value or account ID).
export const LEASE_SCHEMA = `CREATE TABLE IF NOT EXISTS family_location_leases (
  id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, member_id TEXT NOT NULL,
  subject TEXT NOT NULL, session_key TEXT NOT NULL,
  expires_ms INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
  lat REAL, lon REAL, recorded_ms INTEGER, UNIQUE (circle_id, member_id)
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
      revoked = 0, lat = NULL, lon = NULL, recorded_ms = NULL`,
  write: `UPDATE family_location_leases SET lat = ?5, lon = ?6, recorded_ms = ?4
    WHERE id = ?1 AND subject = ?2 AND session_key = ?3 AND revoked = 0
    AND expires_ms > ?4 AND ?5 BETWEEN -90 AND 90 AND ?6 BETWEEN -180 AND 180
    AND ${currentMember}`,
  read: `SELECT lat, lon, recorded_ms FROM family_location_leases
    WHERE id = ?1 AND circle_id = ?2 AND expires_ms > ?4 AND revoked = 0
    AND recorded_ms IS NOT NULL AND ${currentMember}
    AND EXISTS (SELECT 1 FROM family_members v WHERE v.circle_id = ?2 AND v.subject = ?3)`,
  stop: `UPDATE family_location_leases SET revoked = 1, lat = NULL, lon = NULL, recorded_ms = NULL
    WHERE id = ?1 AND subject = ?2 AND session_key = ?3`,
  purge: `DELETE FROM family_location_leases WHERE expires_ms <= ?1 OR revoked = 1 OR NOT ${currentMember}`,
} as const;

type Session = Readonly<{ subject: string; sessionKey: string }>;
export class FamilyLocationLeases {
  private readonly db: D1Database;
  constructor(db: D1Database) { this.db = db; }
  async start(actor: Session, circle: string, explicitConsent: boolean, durationMs: number) {
    if (!explicitConsent || !actor.sessionKey || !Number.isInteger(durationMs) ||
        durationMs < 1 || durationMs > 300000) return null;
    const id = crypto.randomUUID(), now = Date.now();
    const result = await this.db.prepare(LEASE_SQL.start)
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
