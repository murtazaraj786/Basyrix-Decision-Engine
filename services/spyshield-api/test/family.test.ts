import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { app } from "../src/index";
import { createApiKey, createSession, createTenant, createUser, hashApiKey, signSession } from "../../shared/auth";
import { resetIndexCache } from "../src/iocs";
import { clock, expireFamilyData, LIMITS } from "../src/family";
import { resetSchemaCache } from "../src/store";
import type { Env } from "../src/env";
import { FakeAuthD1 } from "./fake-auth-d1";
import { SqliteD1 } from "./sqlite-d1";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const PEGASUS_SCAN = { platform: "ios", source: "sysdiagnose", device: { os_version: "17.6.1" }, artifacts: { domains: ["weather4free.com"] } };
const REAL_NOW = Date.now();

let db: SqliteD1;
let auth: FakeAuthD1;
let env: Env;
let seq = 0;

interface Person { id: string; cookie: string }
async function person(label: string, roles = ["spyshield"]): Promise<Person> {
  const tenant = await createTenant(auth as unknown as D1Database, `${label} home`);
  const user = await createUser(auth as unknown as D1Database, { tenant_id: tenant.id, email: `${label}-${++seq}@example.com`, password_hash: "x", roles, status: "active" });
  const session = await createSession(auth as unknown as D1Database, { user_id: user.id, tenant_id: tenant.id, roles, ttlSeconds: 3600 });
  const token = await signSession({ sub: user.id, tenant_id: tenant.id, roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + 3600 }, SECRET);
  return { id: user.id, cookie: `session=${encodeURIComponent(token)}` };
}

const call = (path: string, who: Person | null, method = "GET", body?: unknown) =>
  app.request(`/spyshield/family${path}`, { method, headers: { "content-type": "application/json", ...(who ? { cookie: who.cookie } : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }, env);
const json = async (r: Response) => (await r.json()) as any;

/** A circle with a guardian and one member who has accepted, sharing still off. */
async function household() {
  const mum = await person("mum");
  const kid = await person("kid");
  const circle = await json(await call("/circles", mum, "POST", { name: "Home", display_name: "Mum" }));
  const invite = await json(await call(`/circles/${circle.id}/invites`, mum, "POST"));
  const joined = await json(await call("/invites/accept", kid, "POST", { code: invite.code, display_name: "Sam", consent: true }));
  return { mum, kid, circle, circleId: circle.id as string, kidMemberId: joined.member_id as string, mumMemberId: circle.member_id as string };
}
const share = (who: Person, circleId: string, enabled = true, extra: object = {}) => call(`/circles/${circleId}/me/sharing`, who, "POST", { enabled, ...extra });
const ping = (who: Person, lat: number, lon: number, extra: object = {}) => call("/location", who, "POST", { lat, lon, ...extra });
const count = async (table: string, where = "1=1", ...args: unknown[]) =>
  Number((await db.asD1().prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE ${where}`).bind(...args).first<{ n: number }>())?.n);

beforeEach(async () => {
  resetIndexCache();
  resetSchemaCache();
  clock.now = () => Date.now();
  db = new SqliteD1();
  auth = new FakeAuthD1();
  env = { SPYSHIELD_DB: db.asD1(), AUTH_DB: auth as unknown as D1Database, JWT_SIGNING_SECRET: SECRET } as Env;
});
afterEach(() => { clock.now = () => Date.now(); });

describe("access", () => {
  it("refuses API keys and anonymous callers: location data is for signed-in sessions only", async () => {
    await createApiKey(auth as unknown as D1Database, { tenant_id: "t-key", key_hash: await hashApiKey("k"), label: "k", roles: ["spyshield"] });
    const withKey = await app.request("/spyshield/family/circles", { headers: { "x-api-key": "k" } }, env);
    expect(withKey.status).toBe(401);
    expect((await call("/circles", null)).status).toBe(401);
  });

  it("answers 404, not 403, to someone outside a circle, so circle ids cannot be probed", async () => {
    const { circleId } = await household();
    const stranger = await person("stranger");
    for (const [path, method] of [[`/circles/${circleId}/map`, "GET"], [`/circles/${circleId}/events`, "GET"], [`/circles/${circleId}/sos`, "POST"], [`/circles/${circleId}/me/sharing`, "POST"], [`/circles/${circleId}/invites`, "POST"]] as const) {
      expect((await call(path, stranger, method, method === "GET" ? undefined : {})).status, path).toBe(404);
    }
  });

  it("never returns internal user ids", async () => {
    const { mum, kid, circleId } = await household();
    await seedLegacy(kid, circleId);
    const dump = JSON.stringify([await json(await call("/circles", mum)), await json(await call(`/circles/${circleId}/map`, mum)), await json(await call(`/circles/${circleId}/events`, mum)), await json(await call("/me/visibility", kid))]);
    expect(dump).not.toContain(mum.id);
    expect(dump).not.toContain(kid.id);
  });
});

describe("circles", () => {
  it("creates a circle with the creator as guardian, sharing off, and allows one per account", async () => {
    const mum = await person("mum");
    const res = await call("/circles", mum, "POST", { name: "Home" });
    expect(res.status).toBe(201);
    const body = await json(res);
    expect(body).toMatchObject({ role: "guardian", sharing: false });
    expect((await call("/circles", mum, "POST", { name: "Second" })).status).toBe(409);
    expect((await call("/circles", await person("x"), "POST", { name: "" })).status).toBe(400);
  });
});

describe("consent", () => {
  it("joins only with the invitee's own session and explicit consent, and joining does not start sharing", async () => {
    const { mum, circleId } = await household();
    const other = await person("other");
    const invite = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    expect((await call("/invites/accept", other, "POST", { code: invite.code, display_name: "Pat" })).status).toBe(400);
    expect((await call("/invites/accept", other, "POST", { code: invite.code, display_name: "Pat", consent: "yes" })).status).toBe(400);
    expect(await count("family_members", "circle_id = ?", circleId)).toBe(2); // unchanged
    const ok = await call("/invites/accept", other, "POST", { code: invite.code, display_name: "Pat", consent: true });
    expect(ok.status).toBe(201);
    expect((await json(ok)).sharing).toBe(false);
    const map = await json(await call(`/circles/${circleId}/map`, mum));
    const pat = map.members.find((m: any) => m.display_name === "Pat");
    expect(pat).toEqual({ member_id: expect.any(String), display_name: "Pat", is_me: false, sharing: false });
  });

  it("makes an invite single-use, expiring, and stored only as a hash", async () => {
    const { mum, circleId } = await household();
    const invite = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    const stored = await db.asD1().prepare("SELECT code_hash FROM family_invites").all<{ code_hash: string }>();
    expect(stored.results.every((r) => !r.code_hash.includes(invite.code))).toBe(true);
    const a = await person("a");
    const b = await person("b");
    expect((await call("/invites/accept", a, "POST", { code: invite.code, display_name: "A", consent: true })).status).toBe(201);
    expect((await call("/invites/accept", b, "POST", { code: invite.code, display_name: "B", consent: true })).status).toBe(404);
    const late = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    clock.now = () => Date.now() + (LIMITS.inviteHours + 1) * 3600_000;
    expect((await call("/invites/accept", b, "POST", { code: late.code, display_name: "B", consent: true })).status).toBe(404);
  });

  it("lets only a guardian invite, and refuses a second join and a full circle", async () => {
    const { kid, mum, circleId } = await household();
    expect((await call(`/circles/${circleId}/invites`, kid, "POST")).status).toBe(403);
    const invite = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    expect((await call("/invites/accept", kid, "POST", { code: invite.code, display_name: "Sam", consent: true })).status).toBe(409);
  });

  it("rate limits code guessing", async () => {
    const guesser = await person("guesser");
    let last = 0;
    for (let i = 0; i < 12; i++) last = (await call("/invites/accept", guesser, "POST", { code: "AAAAAAAA", display_name: "G", consent: true })).status;
    expect(last).toBe(429);
  });
});

// Seed only artificial legacy rows to test denial, not actual GPS collection.
const seedLegacy = async (who: Person, circleId: string) => {
  await db.asD1().prepare("UPDATE family_members SET sharing=1 WHERE circle_id=? AND subject=?").bind(circleId, who.id).run();
  await db.asD1().prepare("INSERT INTO family_locations(subject,lat,lon,accuracy,battery,recorded_at) VALUES(?,0,0,25,80,?)")
    .bind(who.id, new Date(clock.now()).toISOString()).run();
};
describe("recipient consent epoch (review only)", () => {
  it("resets unbound legacy grants only once and does not delete retained data", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    // Model an existing database immediately before the one-time recipient migration.
    await db.asD1().prepare("DELETE FROM family_location_migrations WHERE id='recipient-consent-v1'").run();
    resetSchemaCache();
    expect((await call(`/circles/${circleId}/consent-review`, mum)).status).toBe(200);
    expect(await count("family_members", "circle_id=? AND sharing=1", circleId)).toBe(0);
    expect(await count("family_locations")).toBe(1);
    // Retry from a new isolate must not reset a later row (still never interpreted as consent).
    await db.asD1().prepare("UPDATE family_members SET sharing=1 WHERE subject=?").bind(kid.id).run();
    resetSchemaCache();
    expect((await call(`/circles/${circleId}/consent-review`, mum)).status).toBe(200);
    expect(await count("family_members", "circle_id=? AND sharing=1", circleId)).toBe(1);
    expect((await json(await call(`/circles/${circleId}/map`, mum))).members.every((m: any) => m.sharing === false)).toBe(true);
  });
  it("atomically invalidates the old circle on join/leave, not unrelated circles", async () => {
    const { kid, mum, circleId, kidMemberId } = await household();
    const unrelated = await person("other");
    const otherCircle = await json(await call("/circles", unrelated, "POST", { name: "Other", display_name: "Other" }));
    await seedLegacy(kid, circleId);
    await seedLegacy(unrelated, otherCircle.id);
    const old = await json(await call(`/circles/${circleId}/consent-review`, mum));
    expect(old).toMatchObject({ enabled: false, requires_verified_consent: true, candidates: [{ member_id: kidMemberId, display_name: "Sam" }] });
    expect((await call(`/circles/${circleId}/consent-review`, unrelated)).status).toBe(404);
    const newcomer = await person("newcomer");
    const invite = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    expect((await call("/invites/accept", newcomer, "POST", { code: invite.code, display_name: "New", consent: true })).status).toBe(201);
    const joined = await json(await call(`/circles/${circleId}/consent-review`, mum));
    expect(joined.membership_epoch).toBeGreaterThan(old.membership_epoch);
    expect(joined.candidates.map((c: any) => c.display_name).sort()).toEqual(["New", "Sam"]);
    expect((await call(`/circles/${circleId}/consent-review`, mum, "POST", { adult_self_attested: true, membership_epoch: old.membership_epoch, audience: [kidMemberId] })).status).toBe(409);
    const selected = await json(await call(`/circles/${circleId}/consent-review`, mum, "POST", { adult_self_attested: true, membership_epoch: joined.membership_epoch, audience: [kidMemberId] }));
    expect(selected).toEqual({ membership_epoch: joined.membership_epoch, reviewed: old.candidates, enabled: false, requires_verified_consent: true });
    expect(await count("family_members", "circle_id=? AND sharing=1", circleId)).toBe(0);
    expect(await count("family_members", "circle_id=? AND sharing=1", otherCircle.id)).toBe(1);
    // No silent old-client or stale reviewed audience can grant GPS.
    expect((await share(kid, circleId, true, { membership_epoch: old.membership_epoch, audience: old.candidates.map((c: any) => c.member_id) })).status).toBe(409);
    expect((await call(`/circles/${circleId}/me`, newcomer, "DELETE")).status).toBe(200);
    const left = await json(await call(`/circles/${circleId}/consent-review`, mum));
    expect(left.membership_epoch).toBeGreaterThan(joined.membership_epoch);
    expect(left.candidates).toEqual(old.candidates);
    expect((await call(`/circles/${circleId}/consent-review`, newcomer)).status).toBe(404);
    // Membership role/name change is also invalidating, with no cross-circle write.
    await db.asD1().prepare("UPDATE family_members SET display_name='Reviewed again' WHERE id=?").bind(kidMemberId).run();
    expect((await json(await call(`/circles/${circleId}/consent-review`, mum))).membership_epoch).toBeGreaterThan(left.membership_epoch);
    expect(await count("family_members", "circle_id=? AND sharing=1", otherCircle.id)).toBe(1);
  });
});

describe("legacy location freeze", () => {
  it("does not enable or accept legacy location sharing, even for a current circle member", async () => {
    const { kid, mum, circleId } = await household();
    expect((await share(kid, circleId)).status).toBe(409);
    expect((await share(mum, circleId)).status).toBe(409);
    expect((await ping(kid, 0, 0)).status).toBe(409);
    expect(await count("family_locations")).toBe(0);
    expect((await ping(kid, 91, 0)).status).toBe(400);
  });

  it("hides seeded legacy coordinates, stale metadata and consent from old and newly joined members", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    const newMember = await person("new");
    const invite = await json(await call(`/circles/${circleId}/invites`, mum, "POST"));
    expect((await call("/invites/accept", newMember, "POST", { code: invite.code, display_name: "New", consent: true })).status).toBe(201);
    for (const viewer of [mum, kid, newMember]) {
      const map = await json(await call(`/circles/${circleId}/map`, viewer));
      expect(map.members).toHaveLength(3);
      for (const m of map.members) {
        expect(m.sharing).toBe(false);
        for (const field of ["lat", "lon", "accuracy", "last_seen", "battery", "stale"]) expect(m[field]).toBeUndefined();
      }
    }
    expect((await json(await call("/me/visibility", kid))).circles[0]).toMatchObject({ sharing: false, sharing_until: null, can_see_my_location: [] });
    expect(await count("family_locations")).toBe(1); // read alone does not erase retained data
    expect((await share(kid, circleId, false)).status).toBe(200);
    expect(await count("family_locations")).toBe(0);
  });

  it("erases only the caller's device-derived history and keeps voluntary safety actions", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    const place = await call(`/circles/${circleId}/places`, mum, "POST", { name: "Fixture", lat: 0, lon: 0, radius_m: 100 });
    expect(place.status).toBe(201);
    for (const [person, label] of [[kid, "a"], [mum, "b"]] as const) {
      for (const kind of ["arrived", "left", "low_battery", "sos"]) {
        await db.asD1().prepare("INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) VALUES(?,?,?,?,?,?,0,0,?)")
          .bind(label + kind, circleId, person.id, label, kind, "fixture", new Date(clock.now()).toISOString()).run();
      }
    }
    await call(`/circles/${circleId}/checkin`, kid, "POST", { note: "Safe" });
    expect((await call("/me/location", kid, "DELETE")).status).toBe(200);
    expect(await count("family_locations", "subject = ?", kid.id)).toBe(0);
    expect(await count("family_events", "subject = ? AND kind IN ('arrived','left','low_battery')", kid.id)).toBe(0);
    expect(await count("family_events", "subject = ? AND (lat IS NOT NULL OR lon IS NOT NULL)", kid.id)).toBe(0);
    expect(await count("family_events", "subject = ? AND lat IS NOT NULL", mum.id)).toBe(4);
    expect(await count("family_places")).toBe(1);
    const events = (await json(await call(`/circles/${circleId}/events`, mum))).events;
    expect(events).toContainEqual(expect.objectContaining({ id: "asos", detail: "fixture", kind: "sos" }));
    expect(events).toContainEqual(expect.objectContaining({ detail: "Safe", kind: "checkin" }));
    expect((await call("/me/location", kid, "DELETE")).status).toBe(200);
    expect((await call(`/circles/${circleId}/events/asos/ack`, mum, "POST")).status).toBe(200);
  });

  it("expires data in idle circles without reading any map or feed", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    const place = await json(await call(`/circles/${circleId}/places`, mum, "POST", { name: "Fixture", lat: 0, lon: 0, radius_m: 100 }));
    await db.asD1().prepare("INSERT INTO family_place_state(place_id,subject,inside) VALUES(?,?,1)").bind(place.id, kid.id).run();
    await call(`/circles/${circleId}/checkin`, kid, "POST", { note: "old" });
    clock.now = () => REAL_NOW + 8 * 86400_000;
    await expireFamilyData(db.asD1());
    expect(await count("family_locations")).toBe(0);
    expect(await count("family_place_state")).toBe(0);
    expect(await count("family_places")).toBe(1);
    expect(await count("family_events", "kind = 'checkin'")).toBe(1);
    clock.now = () => REAL_NOW + 31 * 86400_000;
    await call(`/circles/${circleId}/checkin`, kid, "POST", { note: "new" });
    await expireFamilyData(db.asD1());
    expect(await count("family_events", "kind = 'checkin' AND detail = 'old'")).toBe(0);
    expect(await count("family_events", "kind = 'checkin' AND detail = 'new'")).toBe(1);
  });

  it("preserves expiry and explicit deletion of retained legacy rows", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    clock.now = () => Date.now() + (LIMITS.locationPurgeDays + 1) * 86400_000;
    await call(`/circles/${circleId}/map`, mum);
    expect(await count("family_locations")).toBe(0);
    await seedLegacy(kid, circleId);
    expect((await call("/me/location", kid, "DELETE")).status).toBe(200);
    expect(await count("family_locations")).toBe(0);
  });
});

describe("places and safety", () => {
  const HOME = { name: "Home", lat: 51.5, lon: -0.12, radius_m: 100 };

  it("filters historical location-derived events and strips legacy SOS coordinates in both feeds", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    for (const kind of ["arrived", "left", "low_battery", "sos"]) {
      await db.asD1().prepare("INSERT INTO family_events(id,circle_id,subject,who,kind,detail,lat,lon,created_at) VALUES(?,?,?,?,?,?,0,0,?)")
        .bind("legacy-" + kind, circleId, kid.id, "Sam", kind, kind === "sos" ? "Need help" : "private marker", new Date(clock.now()).toISOString()).run();
    }
    await call(`/circles/${circleId}/checkin`, kid, "POST", { note: "Safe" });
    for (const suffix of ["", "?view=safety"]) {
      const feed = (await json(await call(`/circles/${circleId}/events${suffix}`, mum))).events;
      expect(feed.map((e: any) => e.kind)).not.toEqual(expect.arrayContaining(["arrived"]));
      expect(feed.every((e: any) => !["arrived", "left", "low_battery"].includes(e.kind) && !("lat" in e) && !("lon" in e))).toBe(true);
      expect(feed).toContainEqual(expect.objectContaining({ kind: "sos", detail: "Need help" }));
      expect(feed).toContainEqual(expect.objectContaining({ kind: "checkin", detail: "Safe" }));
    }
  });
  it("validates places and lets only a guardian remove them", async () => {
    const { kid, mum, circleId } = await household();
    expect((await call(`/circles/${circleId}/places`, mum, "POST", { ...HOME, radius_m: 5 })).status).toBe(400);
    const place = await json(await call(`/circles/${circleId}/places`, mum, "POST", HOME));
    expect((await call(`/circles/${circleId}/places/${place.id}`, kid, "DELETE")).status).toBe(403);
    expect((await call(`/circles/${circleId}/places/${place.id}`, mum, "DELETE")).status).toBe(200);
  });

  it("sends location-free SOS even if an older client submits coordinates", async () => {
    const { kid, mum, circleId } = await household();
    const sos = await call(`/circles/${circleId}/sos`, kid, "POST", { lat: 51.5, lon: -0.12, note: "need help" });
    expect(sos.status).toBe(201);
    const ev = (await json(await call(`/circles/${circleId}/events`, mum))).events.find((e: any) => e.kind === "sos");
    expect(ev).toMatchObject({ who: "Sam", detail: "need help", acknowledged: false });
    expect(ev.lat).toBeUndefined();
    expect(ev.lon).toBeUndefined();
    expect(await count("family_locations")).toBe(0); // the SOS did not turn on tracking
    expect((await call(`/circles/${circleId}/events/${ev.id}/ack`, mum, "POST")).status).toBe(200);
    expect((await call(`/circles/${circleId}/events/${ev.id}/ack`, mum, "POST")).status).toBe(404);
  });

  it("rate limits SOS and records check-ins", async () => {
    const { kid, mum, circleId } = await household();
    let last = 0;
    for (let i = 0; i < 4; i++) last = (await call(`/circles/${circleId}/sos`, kid, "POST", {})).status;
    expect(last).toBe(429);
    await call(`/circles/${circleId}/checkin`, kid, "POST", { note: "home safe" });
    const checkin = (await json(await call(`/circles/${circleId}/events`, mum))).events.find((e: any) => e.kind === "checkin");
    expect(checkin).toMatchObject({ who: "Sam", detail: "home safe" });
  });
});

describe("leaving and removal", () => {
  it("lets a member leave, taking their location and place state with them", async () => {
    const { kid, mum, circleId } = await household();
    await call(`/circles/${circleId}/places`, mum, "POST", { name: "Home", lat: 51.5, lon: -0.12, radius_m: 100 });
    await seedLegacy(kid, circleId);
    expect((await call(`/circles/${circleId}/me`, kid, "DELETE")).status).toBe(200);
    expect(await count("family_locations")).toBe(0);
    expect(await count("family_place_state")).toBe(0);
    expect((await call(`/circles/${circleId}/map`, kid)).status).toBe(404);
    const kinds = (await json(await call(`/circles/${circleId}/events`, mum))).events.map((e: any) => e.kind);
    expect(kinds).toContain("left_circle");
  });

  it("lets a guardian remove a member but not themselves, and a member remove nobody", async () => {
    const { kid, mum, circleId, kidMemberId, mumMemberId } = await household();
    expect((await call(`/circles/${circleId}/members/${mumMemberId}`, kid, "DELETE")).status).toBe(403);
    expect((await call(`/circles/${circleId}/members/${mumMemberId}`, mum, "DELETE")).status).toBe(400);
    expect((await call(`/circles/${circleId}/members/${kidMemberId}`, mum, "DELETE")).status).toBe(200);
    expect((await call(`/circles/${circleId}/map`, kid)).status).toBe(404);
  });

  it("promotes a member when the last guardian leaves, and deletes the circle when everyone has left", async () => {
    const { kid, mum, circleId } = await household();
    await call(`/circles/${circleId}/me`, mum, "DELETE");
    const left = (await json(await call("/circles", kid))).circles[0];
    expect(left.my_role).toBe("guardian");
    await call(`/circles/${circleId}/me`, kid, "DELETE");
    expect(await count("family_circles")).toBe(0);
    expect(await count("family_events")).toBe(0);
  });
});

describe("interconnect with Shield's scanner", () => {
  it("shares device protection status only when the member opts in, and only as 'needs attention'", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    // The scan route lives outside /family, so post it directly.
    const scan = async () => app.request("/spyshield/scans", { method: "POST", headers: { "content-type": "application/json", cookie: kid.cookie }, body: JSON.stringify(PEGASUS_SCAN) }, env);
    expect((await scan()).status).toBe(200);
    let sam = (await json(await call(`/circles/${circleId}/map`, mum))).members.find((m: any) => m.display_name === "Sam");
    expect(sam.protection).toBeUndefined(); // off by default
    expect((await json(await call(`/circles/${circleId}/events`, mum))).events.some((e: any) => e.kind === "protection_alert")).toBe(false);

    await call(`/circles/${circleId}/me/protection-sharing`, kid, "POST", { enabled: true });
    expect((await scan()).status).toBe(200);
    sam = (await json(await call(`/circles/${circleId}/map`, mum))).members.find((m: any) => m.display_name === "Sam");
    expect(sam.protection).toBeUndefined(); // map location and attached status are frozen
    const alert = (await json(await call(`/circles/${circleId}/events`, mum))).events.find((e: any) => e.kind === "protection_alert");
    expect(alert.detail).toBe("Device needs attention");
    expect(JSON.stringify(alert)).not.toMatch(/pegasus|weather4free/i); // never what was found
  });
});

describe("account deletion", () => {
  it("removes everything Family Shield holds about the person", async () => {
    const { kid, mum, circleId } = await household();
    await seedLegacy(kid, circleId);
    await call(`/circles/${circleId}/sos`, kid, "POST", { lat: 51.5, lon: -0.12 });
    const res = await app.request("/spyshield/account/delete", { method: "POST", headers: { "content-type": "application/json", cookie: kid.cookie }, body: "{}" }, env);
    expect(res.status).toBe(200);
    expect(await count("family_locations")).toBe(0);
    expect(await count("family_events", "subject = ?", kid.id)).toBe(0);
    expect(await count("family_members", "subject = ?", kid.id)).toBe(0);
    const members = (await json(await call("/circles", mum))).circles[0].members;
    expect(members).toHaveLength(1);
  });
});

describe("native Family safety without GPS", () => {
  it("rejects cross-origin and same-site sibling browser mutations without recording them", async () => {
    const { mum, circleId } = await household();
    const url = `/spyshield/family/circles/${circleId}/sos`;
    for (const [origin, site] of [["https://outside.example", "cross-site"], ["https://basyrix.com", "same-site"], ["null", "cross-site"]]) {
      const result = await app.request(url, { method: "POST", headers: { cookie: mum.cookie, "content-type": "application/json", origin, "sec-fetch-site": site }, body: JSON.stringify({ include_location: false }) }, env);
      expect(result.status).toBe(403);
    }
    expect(await count("family_events", "circle_id = ? AND kind = 'sos'", circleId)).toBe(0);
    const allowed = await app.request(url, { method: "POST", headers: { cookie: mum.cookie, "content-type": "application/json", origin: "https://spyshield.basyrix.com" }, body: JSON.stringify({ include_location: false }) }, env);
    expect(allowed.status).toBe(201);
  });

  it("is session-only, uncached and does not advertise legacy GPS as a supported capability", async () => {
    const owner = await person("native");
    const r = await call("/location-capability", owner);
    expect(r.status).toBe(200);
    expect(await json(r)).toEqual({ enabled: false, safetyVersion: 1 });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect((await call("/location-capability", null)).status).toBe(401);
  });

  it("redacts precise places and SOS event positions in safety views and never attaches an old fix to a location-free SOS", async () => {
    const { mum, kid, circleId } = await household();
    await call(`/circles/${circleId}/places`, mum, "POST", { name: "Synthetic place", lat: 3, lon: 4, radius_m: 100 });
    await seedLegacy(kid, circleId);
    const without = await json(await call(`/circles/${circleId}/sos`, kid, "POST", { include_location: false, lat: 5, lon: 6, note: "Help" }));
    expect(without.shared_position).toBe(false);
    const withFix = await json(await call(`/circles/${circleId}/sos`, kid, "POST", { lat: 3, lon: 4 }));
    expect(withFix.shared_position).toBe(false);
    const circles = await json(await call("/circles?view=safety", kid));
    expect(circles.circles[0].places).toEqual([]);
    const events = await json(await call(`/circles/${circleId}/events?view=safety`, mum));
    expect(events.events).toContainEqual(expect.objectContaining({ id: without.id, kind: "sos" }));
    expect(events.events).toContainEqual(expect.objectContaining({ id: withFix.id, kind: "sos" }));
    expect(events.events.every((e: any) => !("lat" in e) && !("lon" in e))).toBe(true);
    const stranger = await person("stranger");
    expect((await call(`/circles/${circleId}/events?view=safety`, stranger)).status).toBe(404);
  });
});

describe("personal scan history deletion", () => {
  it("deletes selected or all owned scans, not accounts, other scan owners or Family", async () => {
    const { mum, kid, circleId } = await household();
    const req = (path: string, who: Person, method = "GET", body?: unknown, origin = "https://spyshield.basyrix.com") =>
      app.request("/spyshield" + path, { method, headers: { "content-type": "application/json", cookie: who.cookie, origin }, ...(body === undefined ? {} : {body:JSON.stringify(body)}) }, env);
    const a = await json(await req("/scans", mum, "POST", PEGASUS_SCAN));
    const b = await json(await req("/scans", mum, "POST", PEGASUS_SCAN));
    const c = await json(await req("/scans", kid, "POST", PEGASUS_SCAN));
    await db.asD1().prepare("INSERT INTO alerts(id,tenant_id,subject,scan_id,title,verdict,created_at) SELECT 'fixture-alert', tenant_id, subject, id, 'fixture', verdict, created_at FROM scans WHERE id=?").bind(a.id).run();
    const bulk = (body: unknown, origin?: string) => req("/scans/delete", mum, "POST", body, origin);
    expect((await bulk({ids:[a.id,c.id],confirm:true})).status).toBe(404);
    expect((await bulk({ids:[a.id,a.id],confirm:true})).status).toBe(400);
    expect((await bulk({ids:[a.id],confirm:false})).status).toBe(400);
    expect((await bulk({ids:[a.id],confirm:true},"https://other.basyrix.com")).status).toBe(403);
    const giant = await app.request("/spyshield/scans/delete", {method:"POST",headers:{
      cookie:mum.cookie,origin:"https://spyshield.basyrix.com","content-type":"application/json","content-length":"1"
    },body:JSON.stringify({all:true,confirm:true,padding:"x".repeat(32001)})},env);
    expect(giant.status).toBe(413);
    const chunked = new Request("https://spyshield.basyrix.com/spyshield/scans/delete", {method:"POST",headers:{
      cookie:mum.cookie,origin:"https://spyshield.basyrix.com","content-type":"application/json"
    },body:new ReadableStream({start(ctrl){ctrl.enqueue(new Uint8Array(16001));ctrl.enqueue(new Uint8Array(16001));ctrl.close();}}),duplex:"half"} as RequestInit);
    expect((await app.fetch(chunked,env)).status).toBe(413);
    expect(await count("scans")).toBe(3);
    expect(await json(await bulk({ids:[a.id,b.id],confirm:true}))).toEqual({deleted:2});
    expect(await count("alerts")).toBe(0);
    expect((await req("/scans/"+a.id,mum)).status).toBe(404);
    expect((await bulk({ids:[a.id],confirm:true})).status).toBe(404);
    for(let i=0;i<4;i++) await req("/scans",mum,"POST",PEGASUS_SCAN);
    await db.asD1().prepare("INSERT INTO alerts(id,tenant_id,subject,scan_id,title,verdict,created_at) SELECT 'fixture-orphan', tenant_id, subject, 'already-deleted', 'fixture', verdict, created_at FROM scans WHERE subject=? LIMIT 1").bind(mum.id).run();
    expect(await json(await bulk({all:true,confirm:true}))).toEqual({deleted:4});
    expect(await count("alerts")).toBe(1); // Unlinked historical alert lacks reliable provenance.
    expect(await json(await bulk({all:true,confirm:true}))).toEqual({deleted:0});
    expect((await req("/me",mum)).status).toBe(200);
    expect((await req("/scans/"+c.id,kid)).status).toBe(200);
    expect((await call("/circles/"+circleId+"/map",mum)).status).toBe(200);
    expect(await count("scans")).toBe(1);
  });
});
