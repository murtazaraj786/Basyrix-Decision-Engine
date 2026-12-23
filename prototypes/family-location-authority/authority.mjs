// Unmounted authority experiment: no Worker import, routes, secrets, environment or GPS access.
// Caller supplies a disposable SQLite database with the signed-in user and circle membership;
// this validates co-location semantics before choosing a production data migration.
// Derived from the earlier family-location-lease.ts STAGING_LEASE_SQL prototype.
export const authoritySchema = [
  `ALTER TABLE family_circles ADD COLUMN membership_epoch INTEGER NOT NULL DEFAULT 0`,
  `CREATE TRIGGER family_epoch_insert AFTER INSERT ON family_members BEGIN
    UPDATE family_circles SET membership_epoch=membership_epoch+1 WHERE id=NEW.circle_id;
  END`,
  `CREATE TRIGGER family_epoch_delete AFTER DELETE ON family_members BEGIN
    UPDATE family_circles SET membership_epoch=membership_epoch+1 WHERE id=OLD.circle_id;
  END`,
  `CREATE TRIGGER family_epoch_update AFTER UPDATE OF id,circle_id,subject,display_name,role ON family_members BEGIN
    UPDATE family_circles SET membership_epoch=membership_epoch+1 WHERE id IN (OLD.circle_id,NEW.circle_id);
  END`,
  `CREATE TABLE family_location_authority (
    id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, member_id TEXT NOT NULL,
    subject TEXT NOT NULL, session_key TEXT NOT NULL, expires_ms INTEGER NOT NULL,
    membership_epoch INTEGER NOT NULL, audience_json TEXT NOT NULL,
    lat REAL, lon REAL, accuracy_m REAL, captured_ms INTEGER,
    UNIQUE (circle_id, member_id)
  )`
];

const session = (sid, subject, now) => `EXISTS (SELECT 1 FROM sessions s JOIN users u
  ON u.id=s.user_id AND u.tenant_id=s.tenant_id
  WHERE s.id=${sid} AND s.user_id=${subject} AND s.revoked_at IS NULL AND u.status='active'
  AND julianday(s.expires_at)>julianday(${now}/1000.0, 'unixepoch'))`;
const intact = `EXISTS (SELECT 1 FROM family_circles c JOIN family_members m ON m.circle_id=c.id
  WHERE c.id=family_location_authority.circle_id AND c.membership_epoch=family_location_authority.membership_epoch
  AND m.id=family_location_authority.member_id AND m.subject=family_location_authority.subject)`;
const audience = (circle, subject) => `(SELECT COALESCE(json_group_array(id),'[]')
  FROM (SELECT id FROM family_members WHERE circle_id=${circle} AND subject<>${subject} ORDER BY id))`;
const freshSender = now => `${intact} AND expires_ms>${now}
  AND ${session("session_key", "family_location_authority.subject", now)}`;

export const authoritySql = {
  // View only your current circle audience and epoch in your own active personal session.
  review: `SELECT c.membership_epoch AS membershipEpoch, ${audience("?1", "?2")} AS audienceJson
    FROM family_circles c JOIN family_members m ON c.id=m.circle_id
    WHERE c.id=?1 AND m.subject=?2 AND ${session("?3","?2","?4")}`,
  // Caller has validated adult self-attestation and explicit consent outside SQL. The exact
  // audience and epoch they reviewed must still match at the moment this insert executes.
  start: `INSERT INTO family_location_authority
    (id,circle_id,member_id,subject,session_key,expires_ms,membership_epoch,audience_json)
    SELECT ?1,c.id,m.id,m.subject,?4,?5,c.membership_epoch,?8
    FROM family_circles c JOIN family_members m ON c.id=m.circle_id
    WHERE c.id=?2 AND m.subject=?3 AND ?5>?6 AND ?5-?6<=300000
    AND c.membership_epoch=?7 AND ?8=${audience("?2","?3")} AND json_array_length(?8)>0
    AND ${session("?4","?3","?6")}
    ON CONFLICT(circle_id,member_id) DO UPDATE SET id=excluded.id,session_key=excluded.session_key,
    expires_ms=excluded.expires_ms,membership_epoch=excluded.membership_epoch,audience_json=excluded.audience_json,
    lat=NULL,lon=NULL,accuracy_m=NULL,captured_ms=NULL`,
  // The first native integration is one explicit fix, not a continuous collector.
  storeOne: `UPDATE family_location_authority SET lat=?6,lon=?7,accuracy_m=?8,captured_ms=?9
    WHERE id=?1 AND circle_id=?2 AND subject=?3 AND session_key=?4 AND ${freshSender("?5")}
    AND captured_ms IS NULL AND ?6 BETWEEN -90 AND 90 AND ?7 BETWEEN -180 AND 180
    AND ?8 BETWEEN 0 AND 10000 AND ?9>?5-60000 AND ?9<=?5`,
  read: `SELECT lat,lon,accuracy_m AS accuracyMeters,captured_ms AS capturedAtMs,expires_ms AS expiresAtMs
    FROM family_location_authority WHERE id=?1 AND circle_id=?2 AND ${freshSender("?5")}
    AND captured_ms>?5-60000 AND captured_ms<=?5 AND ${session("?4","?3","?5")}
    AND EXISTS (SELECT 1 FROM family_members v WHERE v.circle_id=?2 AND v.subject=?3
      AND (v.id=family_location_authority.member_id OR EXISTS (
      SELECT 1 FROM json_each(family_location_authority.audience_json) a WHERE a.value=v.id)))`,
  stop: `DELETE FROM family_location_authority WHERE id=?1 AND circle_id=?2 AND subject=?3 AND session_key=?4
    AND ${session("?4","?3","?5")}`,
  verify: `SELECT 1 AS active WHERE ${session("?2","?1","?3")}`,
  stopMine: `DELETE FROM family_location_authority WHERE subject=?1 AND ${session("?2","?1","?3")}`,
  purge: `DELETE FROM family_location_authority WHERE NOT (${freshSender("?1")}) OR
    (captured_ms IS NOT NULL AND captured_ms<=?1-60000)`
};

// Gated, direct synthetic test adapter only. No network or device capability.
export function createDisposableAuthority(db, { enabled = false, now = Date.now } = {}) {
  function permitted() {
    // The caller must deliberately opt in and use an in-memory fixture marker.
    if (enabled !== true) return false;
    try { return db.prepare("SELECT mode FROM family_fixture_marker").get()?.mode === "synthetic-only"; } catch { return false; }
  }
  const bind = (sql, mode, values) => db.prepare(sql)[mode](Object.fromEntries(values.map((v, i) => [String(i+1),v])));
  const run = (sql, ...values) => Number(bind(sql, "run", values).changes);
  const get = (sql, ...values) => bind(sql, "get", values);
  const actorOk = a => typeof a?.subject === "string" && a.subject.length>0 && typeof a?.sessionKey === "string" && a.sessionKey.length>0;
  return {
    review(a,circle) {
      if (!permitted() || !actorOk(a)) return null;
      return get(authoritySql.review,circle,a.subject,a.sessionKey,now()) ?? null;
    },
    start(a,circle,id,confirm) {
      if (!permitted() || !actorOk(a) || confirm?.adultSelfAttested!==true || confirm?.consent!==true ||
          !Number.isInteger(confirm?.durationMs) || confirm.durationMs<1 || confirm.durationMs>300000 ||
          !Number.isSafeInteger(confirm?.membershipEpoch) || !Array.isArray(confirm?.audience) ||
          !confirm.audience.every(v=>typeof v==="string") || new Set(confirm.audience).size!==confirm.audience.length) return false;
      const t=now();
      const audience=JSON.stringify([...confirm.audience].sort());
      return run(authoritySql.start,id,circle,a.subject,a.sessionKey,t+confirm.durationMs,t,confirm.membershipEpoch,audience)===1;
    },
    put(a,circle,id,fix) {
      if (!permitted() || !actorOk(a) || !Number.isFinite(fix?.lat) || !Number.isFinite(fix?.lon) ||
          !Number.isFinite(fix?.accuracyMeters) || !Number.isSafeInteger(fix?.capturedAtMs)) return false;
      return run(authoritySql.storeOne,id,circle,a.subject,a.sessionKey,now(),fix.lat,fix.lon,fix.accuracyMeters,fix.capturedAtMs)===1;
    },
    read(a,circle,id) {
      if (!permitted() || !actorOk(a)) return null;
      return get(authoritySql.read,id,circle,a.subject,a.sessionKey,now()) ?? null;
    },
    stop(a,circle,id) {
      if (!permitted() || !actorOk(a)) return false;
      return run(authoritySql.stop,id,circle,a.subject,a.sessionKey,now())===1;
    },
    stopMine(a) {
      if (!permitted() || !actorOk(a)) return false;
      const t=now();
      if (!get(authoritySql.verify,a.subject,a.sessionKey,t)) return false;
      run(authoritySql.stopMine,a.subject,a.sessionKey,t);
      // Re-check in the event a session was revoked between statements. The delete itself
      // also enforces the active session predicate.
      return !!get(authoritySql.verify,a.subject,a.sessionKey,t);
    },
    purge() { return permitted() ? run(authoritySql.purge,now()) : 0; },
  };
}
