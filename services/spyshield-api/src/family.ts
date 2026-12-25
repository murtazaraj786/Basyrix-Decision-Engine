/**
 * Family Shield: consent-based location sharing and safety monitoring for a household.
 *
 * Shield exists to protect people from stalkerware, so this feature is built so that it cannot be
 * used as one. The rules below are enforced in code (and pinned by test/family.test.ts), not left
 * to a policy page:
 *
 * - Everything needs a signed-in session. API keys never reach location data.
 * - Joining a circle takes the invitee's own signed-in session, a single-use invite code, and an
 *   explicit `consent: true`. Nobody can be added by someone else, and there is no add-by-email.
 * - GPS is currently paused, including legacy APIs, until verified audience-bound consent exists.
 *   Location writes and sharing enable are refused; map and events do not disclose device location,
 *   last seen, battery or location-derived activity. Stop/delete and normal retention remain.
 * - Nothing is covert. Starting or pausing sharing, joining, leaving and removal all appear in the
 *   circle's activity feed, and GET /me/visibility tells a person exactly who can see them now.
 * - A person can leave a circle, or erase everything with DELETE /me/location, at any time. A
 *   guardian can remove a member (which only ever reduces what is visible); a guardian can never
 *   turn someone's sharing on.
 * - Responses never contain internal user ids: members are addressed by an opaque member id that
 *   is unique to one circle.
 * - Device protection status (the interconnect with Shield's scanner) is opt-in per member, off by
 *   default, and only ever says "needs attention", never what was found.
 */
import { Hono, type Context } from "hono";
import type { AuthContext } from "../../shared/auth";
import type { Env } from "./env";
import { isPendingApproval } from "../../shared/auth/permissions";
import { allow, ensureSchema, sha256Hex } from "./store";

export const LIMITS = {
  circlesOwned: 1,
  members: 10,
  pendingInvites: 10,
  places: 10,
  inviteHours: 48,
  locationFreshHours: 24,
  locationPurgeDays: 7,
  eventRetentionDays: 30,
  lowBattery: 15,
  nameMax: 40,
  noteMax: 200,
} as const;

/** Test hook: lets tests move time without fake timers. */
export const clock = { now: () => Date.now() };

type Vars = { auth: AuthContext };
type Ctx = Context<{ Bindings: Env; Variables: Vars }>;
export const family = new Hono<{ Bindings: Env; Variables: Vars }>();

interface MemberRow {
  id: string;
  circle_id: string;
  subject: string;
  display_name: string;
  role: "guardian" | "member";
  sharing: number;
  sharing_until: string | null;
  share_protection: number;
  joined_at: string;
}
interface PlaceRow { id: string; circle_id: string; name: string; lat: number; lon: number; radius_m: number }
interface LocationRow { subject: string; lat: number; lon: number; accuracy: number | null; battery: number | null; recorded_at: string }

const iso = (ms = clock.now()) => new Date(ms).toISOString();
// Fail closed until an audience-bound, session-revocable grant is implemented.
// This is a source-level freeze, never an environment or tenant switch.
const LEGACY_LOCATION_AUTHORITY = false;
const storedSharingNow = (m: MemberRow) => m.sharing === 1 && (!m.sharing_until || Date.parse(m.sharing_until) > clock.now());
const sharingNow = (m: MemberRow) => LEGACY_LOCATION_AUTHORITY && storedSharingNow(m);
const clean = (v: unknown, max: number): string | null => {
  if (typeof v !== "string") return null;
  // eslint-disable-next-line no-control-regex
  const s = v.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return s.length >= 1 && s.length <= max ? s : null;
};
const num = (v: unknown, min: number, max: number): number | null =>
  typeof v === "number" && Number.isFinite(v) && v >= min && v <= max ? v : null;
const changes = (r: unknown) => Number((r as { meta?: { changes?: number } }).meta?.changes ?? 0);

async function readBody(c: Ctx): Promise<Record<string, unknown>> {
  try {
    const b = await c.req.json();
    return b && typeof b === "object" && !Array.isArray(b) ? (b as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function haversine(aLat: number, aLon: number, bLat: number, bLon: number): number {
  const r = (d: number) => (d * Math.PI) / 180;
  const h = Math.sin(r(bLat - aLat) / 2) ** 2 + Math.cos(r(aLat)) * Math.cos(r(bLat)) * Math.sin(r(bLon - aLon) / 2) ** 2;
  return 2 * 6371000 * Math.asin(Math.sqrt(h));
}

// ---- data helpers ---------------------------------------------------------------------------------

async function membership(db: D1Database, circleId: string, subject: string): Promise<MemberRow | null> {
  return db.prepare("SELECT * FROM family_members WHERE circle_id = ? AND subject = ?").bind(circleId, subject).first<MemberRow>();
}
async function membersOf(db: D1Database, circleId: string): Promise<MemberRow[]> {
  return (await db.prepare("SELECT * FROM family_members WHERE circle_id = ? ORDER BY joined_at, id").bind(circleId).all<MemberRow>()).results;
}
async function placesOf(db: D1Database, circleId: string): Promise<PlaceRow[]> {
  return (await db.prepare("SELECT * FROM family_places WHERE circle_id = ? ORDER BY created_at, id").bind(circleId).all<PlaceRow>()).results;
}
async function addEvent(
  db: D1Database,
  e: { circle_id: string; subject: string; who: string; kind: string; place_id?: string; detail?: string | null; lat?: number | null; lon?: number | null }
): Promise<string> {
  const id = crypto.randomUUID();
  await db
    .prepare("INSERT INTO family_events (id, circle_id, subject, who, kind, place_id, detail, lat, lon, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(id, e.circle_id, e.subject, e.who, e.kind, e.place_id ?? null, e.detail ?? null, e.lat ?? null, e.lon ?? null, iso())
    .run();
  return id;
}

/** A location row exists only while someone is sharing it with at least one circle. */
async function purgeLocationIfUnshared(db: D1Database, subject: string): Promise<void> {
  const rows = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  if (!rows.some(storedSharingNow)) {
    await db.prepare("DELETE FROM family_locations WHERE subject = ?").bind(subject).run();
    await db.prepare("DELETE FROM family_place_state WHERE subject = ?").bind(subject).run();
  }
}

async function deleteCircle(db: D1Database, circleId: string): Promise<void> {
  await db.prepare("DELETE FROM family_place_state WHERE place_id IN (SELECT id FROM family_places WHERE circle_id = ?)").bind(circleId).run();
  for (const t of ["family_places", "family_events", "family_invites", "family_members", "family_circles"]) {
    await db.prepare(`DELETE FROM ${t} WHERE ${t === "family_circles" ? "id" : "circle_id"} = ?`).bind(circleId).run();
  }
}

/** Takes a person out of a circle and everything that depended on them being in it. */
async function removeMember(db: D1Database, m: MemberRow, kind: "left_circle" | "removed"): Promise<void> {
  await db.prepare("DELETE FROM family_place_state WHERE subject = ? AND place_id IN (SELECT id FROM family_places WHERE circle_id = ?)").bind(m.subject, m.circle_id).run();
  await db.prepare("DELETE FROM family_members WHERE id = ?").bind(m.id).run();
  const rest = await membersOf(db, m.circle_id);
  if (rest.length === 0) await deleteCircle(db, m.circle_id);
  else {
    await addEvent(db, { circle_id: m.circle_id, subject: m.subject, who: m.display_name, kind });
    // A circle always keeps a guardian: the longest-standing member takes over if the last one goes.
    if (!rest.some((r) => r.role === "guardian")) await db.prepare("UPDATE family_members SET role = 'guardian' WHERE id = ?").bind(rest[0].id).run();
  }
  await purgeLocationIfUnshared(db, m.subject);
}

/** Everything Family Shield holds about one person. Called from the account-deletion route. */
export async function deleteFamilyData(db: D1Database, subject: string): Promise<{ circles_left: number }> {
  await ensureSchema(db);
  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  for (const m of mine) await removeMember(db, m, "left_circle");
  await db.prepare("DELETE FROM family_events WHERE subject = ?").bind(subject).run();
  await db.prepare("DELETE FROM family_invites WHERE created_by = ?").bind(subject).run();
  await db.prepare("DELETE FROM family_locations WHERE subject = ?").bind(subject).run();
  await db.prepare("DELETE FROM family_place_state WHERE subject = ?").bind(subject).run();
  await db.prepare("DELETE FROM rate_limits WHERE key LIKE ?").bind(`family:%:${subject}`).run();
  return { circles_left: mine.length };
}

// ---- gate -------------------------------------------------------------------------------------------

family.use("*", async (c, next) => {
  c.header("cache-control", "no-store");
  c.header("x-content-type-options", "nosniff");
  // Browser mutations may originate only on Shield itself (not sibling sites). Native
  // HTTPS clients set this same Origin; older headerless non-browser API callers still
  // have to present their own session. This is an additional CSRF defense, not auth.
  if (c.req.method !== "GET" && c.req.method !== "HEAD") {
    const origin = c.req.header("origin");
    const fetchSite = c.req.header("sec-fetch-site");
    if ((origin !== undefined && origin !== "https://spyshield.basyrix.com") ||
        (fetchSite !== undefined && fetchSite !== "same-origin" && fetchSite !== "none")) {
      return c.json({ detail: "Family mutations must originate from Shield" }, 403);
    }
  }
  const auth = c.get("auth");
  if (auth.kind !== "session") return c.json({ detail: "sign in to use Family Shield (API keys cannot reach it)" }, 401);
  // Family Shield shares locations between people, so it waits for admin approval like every other
  // feature beyond the basic scanner.
  if (isPendingApproval(auth.roles)) return c.json({ detail: "Family Shield is available once an admin approves your account" }, 403);
  await ensureSchema(c.env.SPYSHIELD_DB);
  await next();
});

/** The caller's membership of :id, or a 404 (never 403: a non-member must not learn a circle exists). */
async function requireMember(c: Ctx): Promise<MemberRow | Response> {
  const m = await membership(c.env.SPYSHIELD_DB, c.req.param("id") ?? "", c.get("auth").subject);
  return m ?? c.json({ detail: "no such circle" }, 404);
}
async function requireGuardian(c: Ctx): Promise<MemberRow | Response> {
  const m = await requireMember(c);
  if (m instanceof Response) return m;
  return m.role === "guardian" ? m : c.json({ detail: "only a guardian can do this" }, 403);
}

// ---- circles ----------------------------------------------------------------------------------------

family.post("/circles", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const body = await readBody(c);
  const name = clean(body.name, LIMITS.nameMax);
  if (!name) return c.json({ detail: `name is required (1 to ${LIMITS.nameMax} characters)` }, 400);
  const display = clean(body.display_name, LIMITS.nameMax) ?? "Me";
  const owned = await db.prepare("SELECT COUNT(*) AS n FROM family_circles WHERE owner = ?").bind(subject).first<{ n: number }>();
  if ((owned?.n ?? 0) >= LIMITS.circlesOwned) return c.json({ detail: "you already have a family circle" }, 409);
  const id = crypto.randomUUID();
  await db.prepare("INSERT INTO family_circles (id, name, owner, created_at) VALUES (?, ?, ?, ?)").bind(id, name, subject, iso()).run();
  const memberId = crypto.randomUUID();
  await db
    .prepare("INSERT INTO family_members (id, circle_id, subject, display_name, role, sharing, share_protection, joined_at) VALUES (?, ?, ?, ?, 'guardian', 0, 0, ?)")
    .bind(memberId, id, subject, display, iso())
    .run();
  return c.json({ id, name, member_id: memberId, role: "guardian", sharing: false }, 201);
});

async function summary(db: D1Database, circleId: string, viewer: string, safetyOnly = false) {
  const circle = await db.prepare("SELECT id, name FROM family_circles WHERE id = ?").bind(circleId).first<{ id: string; name: string }>();
  const ms = await membersOf(db, circleId);
  return {
    id: circleId,
    name: circle?.name ?? "",
    members: ms.map((m) => ({ member_id: m.id, display_name: m.display_name, role: m.role, sharing: sharingNow(m), is_me: m.subject === viewer })),
    places: safetyOnly ? [] : (await placesOf(db, circleId)).map((p) => ({ id: p.id, name: p.name, lat: p.lat, lon: p.lon, radius_m: p.radius_m })),
  };
}

family.get("/circles", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  const circles = [];
  for (const m of mine) circles.push({ ...(await summary(db, m.circle_id, subject, c.req.query("view") === "safety")), my_role: m.role, my_member_id: m.id });
  return c.json({ circles });
});

// ---- invites and consent ----------------------------------------------------------------------------

const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no 0/O/1/I/L: read aloud or typed from a screen

family.post("/circles/:id/invites", async (c) => {
  const me = await requireGuardian(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  if (!(await allow(db, `family:invite:${me.subject}`, 10, 3600, clock.now()))) return c.json({ detail: "too many invites, try again later" }, 429);
  await db.prepare("DELETE FROM family_invites WHERE expires_at < ?").bind(iso()).run();
  const pending = await db.prepare("SELECT COUNT(*) AS n FROM family_invites WHERE circle_id = ? AND used_at IS NULL").bind(me.circle_id).first<{ n: number }>();
  const members = (await membersOf(db, me.circle_id)).length;
  if (members + (pending?.n ?? 0) >= LIMITS.members || (pending?.n ?? 0) >= LIMITS.pendingInvites) return c.json({ detail: "the circle is full" }, 409);
  const code = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => CODE_ALPHABET[b % CODE_ALPHABET.length]).join("");
  const expires = iso(clock.now() + LIMITS.inviteHours * 3600_000);
  await db.prepare("INSERT INTO family_invites (code_hash, circle_id, created_by, expires_at) VALUES (?, ?, ?, ?)").bind(await sha256Hex(`family-invite:${code}`), me.circle_id, me.subject, expires).run();
  return c.json({ code, expires_at: expires }, 201); // the only time the code is ever shown
});

family.post("/invites/accept", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const body = await readBody(c);
  // Consent is its own explicit field: a missing or false value never joins anyone.
  if (body.consent !== true) return c.json({ detail: "joining a circle needs your explicit consent (consent: true)" }, 400);
  if (!(await allow(db, `family:accept:${subject}`, 10, 3600, clock.now()))) return c.json({ detail: "too many attempts, try again later" }, 429);
  const code = typeof body.code === "string" ? body.code.trim().toUpperCase() : "";
  const display = clean(body.display_name, LIMITS.nameMax);
  if (!/^[A-Z0-9]{8}$/.test(code) || !display) return c.json({ detail: "a valid code and display_name are required" }, 400);
  const invite = await db
    .prepare("SELECT * FROM family_invites WHERE code_hash = ?")
    .bind(await sha256Hex(`family-invite:${code}`))
    .first<{ code_hash: string; circle_id: string; expires_at: string; used_at: string | null }>();
  if (!invite || invite.used_at || Date.parse(invite.expires_at) <= clock.now()) return c.json({ detail: "that invite is not valid" }, 404);
  if (await membership(db, invite.circle_id, subject)) return c.json({ detail: "you are already in this circle" }, 409);
  if ((await membersOf(db, invite.circle_id)).length >= LIMITS.members) return c.json({ detail: "the circle is full" }, 409);
  // Single use, decided by the database so two simultaneous accepts cannot both win.
  const claimed = changes(await db.prepare("UPDATE family_invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL").bind(iso(), invite.code_hash).run());
  if (!claimed) return c.json({ detail: "that invite is not valid" }, 404);
  const memberId = crypto.randomUUID();
  await db
    .prepare("INSERT INTO family_members (id, circle_id, subject, display_name, role, sharing, share_protection, joined_at) VALUES (?, ?, ?, ?, 'member', 0, 0, ?)")
    .bind(memberId, invite.circle_id, subject, display, iso())
    .run();
  await addEvent(db, { circle_id: invite.circle_id, subject, who: display, kind: "joined" });
  return c.json({ circle_id: invite.circle_id, member_id: memberId, role: "member", sharing: false }, 201);
});

// ---- sharing (always the person's own choice) -------------------------------------------------------

family.post("/circles/:id/me/sharing", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  const body = await readBody(c);
  if (typeof body.enabled !== "boolean") return c.json({ detail: "enabled must be true or false" }, 400);
  let until: string | null = null;
  if (body.enabled && body.duration_minutes !== undefined) {
    const mins = num(body.duration_minutes, 1, 1440);
    if (mins === null) return c.json({ detail: "duration_minutes must be between 1 and 1440" }, 400);
    until = iso(clock.now() + mins * 60_000);
  }
  if (body.enabled && !LEGACY_LOCATION_AUTHORITY) return c.json({ detail: "location sharing is paused pending consent verification" }, 409);
  await db.prepare("UPDATE family_members SET sharing = ?, sharing_until = ? WHERE id = ?").bind(body.enabled ? 1 : 0, until, me.id).run();
  await addEvent(db, { circle_id: me.circle_id, subject: me.subject, who: me.display_name, kind: body.enabled ? "sharing_started" : "sharing_paused" });
  if (!body.enabled) await purgeLocationIfUnshared(db, me.subject);
  return c.json({ sharing: body.enabled, sharing_until: until });
});

family.post("/circles/:id/me/protection-sharing", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const body = await readBody(c);
  if (typeof body.enabled !== "boolean") return c.json({ detail: "enabled must be true or false" }, 400);
  await c.env.SPYSHIELD_DB.prepare("UPDATE family_members SET share_protection = ? WHERE id = ?").bind(body.enabled ? 1 : 0, me.id).run();
  return c.json({ share_protection: body.enabled });
});

/** Who can see me right now. The answer to "am I being watched?" must always be one call away. */
family.get("/me/visibility", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  const out = [];
  for (const m of mine) {
    const circle = await db.prepare("SELECT name FROM family_circles WHERE id = ?").bind(m.circle_id).first<{ name: string }>();
    const sharing = sharingNow(m);
    const others = (await membersOf(db, m.circle_id)).filter((o) => o.id !== m.id);
    out.push({
      circle_id: m.circle_id,
      circle_name: circle?.name ?? "",
      sharing,
      sharing_until: sharing ? m.sharing_until : null,
      share_protection: m.share_protection === 1,
      can_see_my_location: sharing ? others.map((o) => o.display_name) : [],
    });
  }
  return c.json({ circles: out });
});

/** Run independently of map/feed reads so idle circles do not retain expired data. */
export async function expireFamilyData(db: D1Database): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM family_locations WHERE recorded_at < ?").bind(iso(clock.now() - LIMITS.locationPurgeDays * 86400_000)).run();
  await db.prepare("DELETE FROM family_place_state WHERE NOT EXISTS (SELECT 1 FROM family_locations WHERE subject = family_place_state.subject)").run();
  await db.prepare("DELETE FROM family_events WHERE created_at < ?").bind(iso(clock.now() - LIMITS.eventRetentionDays * 86400_000)).run();
}

/** Stop sharing everywhere and erase device-derived location records. Voluntary notes remain. */
family.delete("/me/location", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  await db.prepare("UPDATE family_members SET sharing = 0, sharing_until = NULL WHERE subject = ?").bind(subject).run();
  for (const m of mine.filter(storedSharingNow)) await addEvent(db, { circle_id: m.circle_id, subject, who: m.display_name, kind: "sharing_paused" });
  await purgeLocationIfUnshared(db, subject);
  await db.prepare("DELETE FROM family_events WHERE subject = ? AND kind IN ('arrived', 'left', 'low_battery')").bind(subject).run();
  await db.prepare("UPDATE family_events SET lat = NULL, lon = NULL WHERE subject = ? AND (lat IS NOT NULL OR lon IS NOT NULL)").bind(subject).run();
  return c.json({ erased: true });
});

// ---- location -----------------------------------------------------------------------------------------

// Release gate: native safety controls can ship independently of precise GPS. The legacy API
// does not provide a session-bound, circle-scoped lease; this is not a GPS capability.
family.get("/location-capability", (c) => c.json({ enabled: false, safetyVersion: 1 }));

// Review only. This single statement binds the candidate list to the authenticated current
// membership and epoch. Candidates are not yet verified adults, and no grant is issued here.
family.on(["GET", "POST"], "/circles/:id/consent-review", async (c) => {
  const rows = (await c.env.SPYSHIELD_DB.prepare("SELECT e.epoch, m.id AS member_id, m.display_name FROM family_location_epochs e JOIN family_members caller ON caller.circle_id=e.circle_id AND caller.subject=? LEFT JOIN family_members m ON m.circle_id=e.circle_id AND m.id<>caller.id WHERE e.circle_id=? ORDER BY m.id")
    .bind(c.get("auth").subject, c.req.param("id")).all<{ epoch: number; member_id: string | null; display_name: string | null }>()).results;
  if (!rows.length) return c.json({ detail: "no such circle" }, 404);
  const candidates = rows.filter(r => r.member_id !== null).map(r => ({ member_id: r.member_id, display_name: r.display_name }));
  if (c.req.method === "POST") {
    const input = await readBody(c);
    const ids = input.audience;
    if (input.adult_self_attested !== true || !Array.isArray(ids) || ids.length < 1 || ids.length > LIMITS.members - 1 || ids.some(id => typeof id !== "string") || new Set(ids).size !== ids.length) {
      return c.json({ detail: "explicit adult recipient review is required" }, 400);
    }
    if (input.membership_epoch !== rows[0].epoch || ids.some(id => !candidates.some(candidate => candidate.member_id === id))) {
      return c.json({ detail: "circle membership changed; review again" }, 409);
    }
    return c.json({ membership_epoch: rows[0].epoch, reviewed: candidates.filter(c => ids.includes(c.member_id)), enabled: false, requires_verified_consent: true });
  }
  return c.json({ membership_epoch: rows[0].epoch, candidates, enabled: false, requires_verified_consent: true });
});

family.post("/location", async (c) => {
  const { subject } = c.get("auth");
  const db = c.env.SPYSHIELD_DB;
  const body = await readBody(c);
  const lat = num(body.lat, -90, 90);
  const lon = num(body.lon, -180, 180);
  const accuracy = body.accuracy === undefined ? null : num(body.accuracy, 0, 100000);
  const battery = body.battery === undefined ? null : num(body.battery, 0, 100);
  if (lat === null || lon === null || (body.accuracy !== undefined && accuracy === null) || (body.battery !== undefined && battery === null)) {
    return c.json({ detail: "lat, lon (and optional accuracy, battery) must be valid numbers" }, 400);
  }
  if (!LEGACY_LOCATION_AUTHORITY) return c.json({ detail: "location sharing is paused pending consent verification" }, 409);
  if (!(await allow(db, `family:loc:${subject}`, 12, 60, clock.now()))) return c.json({ detail: "too many location updates" }, 429);

  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ?").bind(subject).all<MemberRow>()).results;
  const sharing = mine.filter(sharingNow);
  // Not sharing with anyone: nothing is stored. The device may keep trying; the server keeps refusing.
  if (sharing.length === 0) {
    await purgeLocationIfUnshared(db, subject);
    return c.json({ detail: "you are not sharing your location with any circle" }, 409);
  }
  const previous = await db.prepare("SELECT * FROM family_locations WHERE subject = ?").bind(subject).first<LocationRow>();
  await db
    .prepare(
      "INSERT INTO family_locations (subject, lat, lon, accuracy, battery, recorded_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(subject) DO UPDATE SET lat = excluded.lat, lon = excluded.lon, accuracy = excluded.accuracy, battery = excluded.battery, recorded_at = excluded.recorded_at"
    )
    .bind(subject, lat, lon, accuracy, battery, iso())
    .run();

  let events = 0;
  for (const m of sharing) {
    for (const p of await placesOf(db, m.circle_id)) {
      const inside = haversine(lat, lon, p.lat, p.lon) <= p.radius_m ? 1 : 0;
      const was = await db.prepare("SELECT inside FROM family_place_state WHERE place_id = ? AND subject = ?").bind(p.id, subject).first<{ inside: number }>();
      if ((was?.inside ?? 0) !== inside) {
        await addEvent(db, { circle_id: m.circle_id, subject, who: m.display_name, kind: inside ? "arrived" : "left", place_id: p.id, detail: p.name });
        events++;
      }
      await db.prepare("INSERT INTO family_place_state (place_id, subject, inside) VALUES (?, ?, ?) ON CONFLICT(place_id, subject) DO UPDATE SET inside = excluded.inside").bind(p.id, subject, inside).run();
    }
    // One low-battery event as the level crosses the threshold, not one per update.
    if (battery !== null && battery <= LIMITS.lowBattery && (previous?.battery == null || previous.battery > LIMITS.lowBattery)) {
      await addEvent(db, { circle_id: m.circle_id, subject, who: m.display_name, kind: "low_battery", detail: `${Math.round(battery)}%` });
      events++;
    }
  }
  return c.json({ shared_with: sharing.length, events });
});

family.get("/circles/:id/map", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  await db.prepare("DELETE FROM family_locations WHERE recorded_at < ?").bind(iso(clock.now() - LIMITS.locationPurgeDays * 86400_000)).run();
  const out = [];
  for (const m of await membersOf(db, me.circle_id)) {
    const base = { member_id: m.id, display_name: m.display_name, is_me: m.id === me.id, sharing: sharingNow(m) };
    if (!base.sharing) { out.push(base); continue; }
    const loc = await db.prepare("SELECT * FROM family_locations WHERE subject = ?").bind(m.subject).first<LocationRow>();
    if (!loc) { out.push({ ...base, last_seen: null }); continue; }
    const fresh = Date.parse(loc.recorded_at) > clock.now() - LIMITS.locationFreshHours * 3600_000;
    let protection: "ok" | "needs_attention" | null = null;
    if (m.share_protection === 1) {
      const v = await db.prepare("SELECT verdict FROM scans WHERE subject = ? ORDER BY created_at DESC LIMIT 1").bind(m.subject).first<{ verdict: string }>();
      protection = !v ? null : v.verdict === "compromised" || v.verdict === "suspicious" ? "needs_attention" : "ok";
    }
    out.push(
      fresh
        ? { ...base, lat: loc.lat, lon: loc.lon, accuracy: loc.accuracy, battery: loc.battery, last_seen: loc.recorded_at, protection }
        : { ...base, stale: true, last_seen: loc.recorded_at, protection } // old fixes lose their coordinates
    );
  }
  return c.json({ members: out });
});

// ---- places -----------------------------------------------------------------------------------------

family.post("/circles/:id/places", async (c) => {
  const me = await requireGuardian(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  const body = await readBody(c);
  const name = clean(body.name, LIMITS.nameMax);
  const lat = num(body.lat, -90, 90);
  const lon = num(body.lon, -180, 180);
  const radius = num(body.radius_m, 50, 2000);
  if (!name || lat === null || lon === null || radius === null) return c.json({ detail: "name, lat, lon and radius_m (50 to 2000) are required" }, 400);
  if ((await placesOf(db, me.circle_id)).length >= LIMITS.places) return c.json({ detail: "too many places" }, 409);
  const id = crypto.randomUUID();
  await db.prepare("INSERT INTO family_places (id, circle_id, name, lat, lon, radius_m, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(id, me.circle_id, name, lat, lon, Math.round(radius), me.subject, iso()).run();
  return c.json({ id, name, lat, lon, radius_m: Math.round(radius) }, 201);
});

family.delete("/circles/:id/places/:placeId", async (c) => {
  const me = await requireGuardian(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  const placeId = c.req.param("placeId");
  await db.prepare("DELETE FROM family_place_state WHERE place_id = ? AND place_id IN (SELECT id FROM family_places WHERE circle_id = ?)").bind(placeId, me.circle_id).run();
  const gone = changes(await db.prepare("DELETE FROM family_places WHERE id = ? AND circle_id = ?").bind(placeId, me.circle_id).run());
  return gone ? c.json({ deleted: true }) : c.json({ detail: "no such place" }, 404);
});

// ---- safety: SOS, check-in, feed -----------------------------------------------------------------------

family.post("/circles/:id/sos", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  if (!(await allow(db, `family:sos:${me.subject}`, 3, 600, clock.now()))) return c.json({ detail: "SOS already sent a moment ago" }, 429);
  const body = await readBody(c);
  // An SOS shares a position because the person pressed the button, even if they are not sharing.
  const useLocation = LEGACY_LOCATION_AUTHORITY && body.include_location !== false;
  let lat = useLocation ? num(body.lat, -90, 90) : null;
  let lon = useLocation ? num(body.lon, -180, 180) : null;
  if (useLocation && (lat === null || lon === null) && sharingNow(me)) {
    const loc = await db.prepare("SELECT * FROM family_locations WHERE subject = ?").bind(me.subject).first<LocationRow>();
    if (loc && Date.parse(loc.recorded_at) > clock.now() - 3600_000) { lat = loc.lat; lon = loc.lon; }
  }
  const id = await addEvent(db, { circle_id: me.circle_id, subject: me.subject, who: me.display_name, kind: "sos", detail: clean(body.note, LIMITS.noteMax), lat, lon });
  return c.json({ id, shared_position: lat !== null && lon !== null }, 201);
});

family.post("/circles/:id/checkin", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  if (!(await allow(db, `family:checkin:${me.subject}`, 20, 3600, clock.now()))) return c.json({ detail: "too many check-ins" }, 429);
  const body = await readBody(c);
  const id = await addEvent(db, { circle_id: me.circle_id, subject: me.subject, who: me.display_name, kind: "checkin", detail: clean(body.note, LIMITS.noteMax) });
  return c.json({ id }, 201);
});

family.get("/circles/:id/events", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const db = c.env.SPYSHIELD_DB;
  await db.prepare("DELETE FROM family_events WHERE circle_id = ? AND created_at < ?").bind(me.circle_id, iso(clock.now() - LIMITS.eventRetentionDays * 86400_000)).run();
  const limit = Math.min(Math.max(Number(c.req.query("limit") ?? 50) || 50, 1), 100);
  const rows = (await db.prepare("SELECT * FROM family_events WHERE circle_id = ? AND kind NOT IN ('arrived', 'left', 'low_battery') ORDER BY created_at DESC, id DESC LIMIT ?").bind(me.circle_id, limit).all<{
    id: string; subject: string; who: string; kind: string; detail: string | null; lat: number | null; lon: number | null; created_at: string; ack_by: string | null;
  }>()).results;
  return c.json({
    events: rows.map((e) => ({
      id: e.id, kind: e.kind, who: e.who, is_me: e.subject === me.subject, detail: e.detail, created_at: e.created_at,
      ...(LEGACY_LOCATION_AUTHORITY && c.req.query("view") !== "safety" && e.kind === "sos" && e.lat !== null ? { lat: e.lat, lon: e.lon } : {}),
      ...(e.kind === "sos" ? { acknowledged: e.ack_by !== null } : {}),
    })),
  });
});

family.post("/circles/:id/events/:eventId/ack", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  const done = changes(
    await c.env.SPYSHIELD_DB
      .prepare("UPDATE family_events SET ack_by = ? WHERE id = ? AND circle_id = ? AND kind = 'sos' AND ack_by IS NULL")
      .bind(me.display_name, c.req.param("eventId"), me.circle_id)
      .run()
  );
  return done ? c.json({ acknowledged: true }) : c.json({ detail: "no open SOS with that id" }, 404);
});

// ---- leaving and removal ------------------------------------------------------------------------------

family.delete("/circles/:id/me", async (c) => {
  const me = await requireMember(c);
  if (me instanceof Response) return me;
  await removeMember(c.env.SPYSHIELD_DB, me, "left_circle");
  return c.json({ left: true });
});

family.delete("/circles/:id/members/:memberId", async (c) => {
  const me = await requireGuardian(c);
  if (me instanceof Response) return me;
  const target = await c.env.SPYSHIELD_DB.prepare("SELECT * FROM family_members WHERE id = ? AND circle_id = ?").bind(c.req.param("memberId"), me.circle_id).first<MemberRow>();
  if (!target) return c.json({ detail: "no such member" }, 404);
  if (target.id === me.id) return c.json({ detail: "use leave to remove yourself" }, 400);
  await removeMember(c.env.SPYSHIELD_DB, target, "removed");
  return c.json({ removed: true });
});

/**
 * Called after a scan is saved. A member who opted in to sharing device protection gets one generic
 * "needs attention" event in each circle -- never the verdict detail, family names or evidence.
 */
export async function protectionAlert(db: D1Database, subject: string, verdict: string): Promise<void> {
  if (verdict !== "compromised" && verdict !== "suspicious") return;
  await ensureSchema(db);
  const mine = (await db.prepare("SELECT * FROM family_members WHERE subject = ? AND share_protection = 1").bind(subject).all<MemberRow>()).results;
  for (const m of mine) await addEvent(db, { circle_id: m.circle_id, subject, who: m.display_name, kind: "protection_alert", detail: "Device needs attention" });
}
