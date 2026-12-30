// Isolated test fixture, not a deployed service or client. No customer records, I/O or collection.
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

const NOW = 100000;
const keys = ["patchAge", "screenLock", "usbDebugging", "managementScope"];
const enums = {
  patchAge: ["recent", "old", "unknown"],
  screenLock: ["secure", "not_secure", "unknown"],
  usbDebugging: ["enabled", "disabled", "unknown"],
  managementScope: ["device_owner", "profile_owner", "managed_profile", "unverified"],
};
function valid(p) {
  return p && typeof p === "object" && !Array.isArray(p) &&
    Object.keys(p).length === keys.length &&
    keys.every(k => Object.hasOwn(p, k) && enums[k].includes(p[k]));
}
const bytes = (c, p) => Buffer.from(JSON.stringify(["shield-android-posture-preview-v1", c.id, c.tenant, c.device, c.keyId, c.expires, ...keys.map(k => p[k])]));
const posture = { patchAge: "old", screenLock: "not_secure", usbDebugging: "enabled", managementScope: "device_owner" };
function findings(p) {
  const out = [];
  if (p.patchAge === "old") out.push("patch_age_review");
  if (p.screenLock === "not_secure") out.push("screen_lock_review");
  if (p.usbDebugging === "enabled") out.push("usb_debugging_review");
  return out;
}
function fixture() {
  // Real hardware trust and management/ownership attestation are deliberately absent.
  // The synthetic registry alone supplies verified identity; clients cannot register themselves.
  const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const wrongKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const device = { tenant: "synthetic-a", id: "synthetic-asset", keyId: "test-key",
    publicKey: key.publicKey, corporateVerified: true, hardwareVerified: true, grant: true, revoked: false };
  const operator = { kind: "fixture_verified_local_operator", tenant: device.tenant, device: device.id };
  const admin = { kind: "fixture_session", tenant: device.tenant, role: "tenant_admin", entitled: true };
  const active = () => device.corporateVerified && device.hardwareVerified && device.grant && !device.revoked;
  const local = a => a.kind === operator.kind && a.tenant === device.tenant && a.device === device.id;
  const pending = new Map();
  let latest = null;
  function challenge(a, localConfirmation, now) {
    if (!active() || !local(a) || localConfirmation !== true) return null;
    const c = Object.freeze({ id: randomUUID(), tenant: device.tenant, device: device.id, keyId: device.keyId, expires: now + 60_000 });
    pending.set(c.id, c);
    return c;
  }
  function accept(a, c, p, proof, now) {
    if (!active() || !local(a) || !valid(p)) return false;
    const original = pending.get(c.id);
    if (!original || original.expires <= now || original.expires > now + 60_000 ||
      original.keyId !== device.keyId || !bytes(c, p).equals(bytes(original, p)) ||
      !verify("sha256", bytes(original, p), device.publicKey, proof)) return false;
    // Production needs a transaction spanning grant recheck + nonce consumption + evidence store.
    pending.delete(c.id);
    latest = Object.freeze({ device: device.id, observedAt: now, findings: findings(p), verdict: "posture_review_not_malware", posture: Object.freeze({ ...p }) });
    return true;
  }
  function review(a, now) {
    if (!active() || a.kind !== admin.kind || a.tenant !== device.tenant || !a.entitled ||
        a.role !== "tenant_admin" || !latest || now - latest.observedAt > 300_000) return null;
    return structuredClone(latest);
  }
  function revoke() {
    device.revoked = true;
    pending.clear();
    latest = null;
  }
  return { key, wrongKey, device, operator, admin, challenge, accept, review, revoke };
}
const sig = (f, c, p = posture, privateKey = f.key.privateKey) => sign("sha256", bytes(c, p), privateKey);

test("shared scan bearer and admin cannot initiate a local assessment", () => {
  const f = fixture();
  assert.equal(f.challenge(f.admin, true, NOW), null);
  assert.equal(f.challenge({ kind: "scan_enrollment_bearer", tenant: f.device.tenant, device: f.device.id }, true, NOW), null);
  assert.equal(f.challenge(f.operator, false, NOW), null);
  assert.equal(f.challenge({ ...f.operator, tenant: "other" }, true, NOW), null);
  f.device.corporateVerified = false;
  assert.equal(f.challenge(f.operator, true, NOW), null);
  f.device.corporateVerified = true;
  f.device.hardwareVerified = false;
  assert.equal(f.challenge(f.operator, true, NOW), null);
});
test("strict metadata schema, wrong key, tamper and stale challenge denied", () => {
  const f = fixture(), c = f.challenge(f.operator, true, NOW);
  for (const p of [{...posture, arbitrary: "x"}, {...posture, patchAge: "2026-12"}, {...posture, usbDebugging: true}]) {
    assert.equal(f.accept(f.operator, c, p, sig(f, c), NOW), false);
  }
  assert.equal(f.accept(f.operator, c, posture, sig(f, c, posture, f.wrongKey.privateKey), NOW), false);
  assert.equal(f.accept(f.operator, {...c, tenant: "other"}, posture, sig(f, c), NOW), false);
  assert.equal(f.accept(f.operator, c, {...posture, patchAge: "recent"}, sig(f, c), NOW), false);
  assert.equal(f.accept(f.operator, c, posture, sig(f, c), c.expires), false);
});
test("one review only, same tenant entitled admin, posture not malware", () => {
  const f = fixture(), c = f.challenge(f.operator, true, NOW), proof = sig(f, c);
  assert.equal(f.accept(f.operator, c, posture, proof, NOW), true);
  assert.equal(f.accept(f.operator, c, posture, proof, NOW), false);
  const report = f.review(f.admin, NOW);
  assert.equal(report.verdict, "posture_review_not_malware");
  assert.deepEqual(report.findings, ["patch_age_review", "screen_lock_review", "usb_debugging_review"]);
  assert.equal(f.review({...f.admin, tenant: "other"}, NOW), null);
  assert.equal(f.review({...f.admin, entitled: false}, NOW), null);
  assert.equal(f.review({...f.admin, role: "customer"}, NOW), null);
  assert.equal(f.review(f.admin, NOW + 300_001), null);
});
test("revocation or grant removal denies both queued evidence and review", () => {
  const f = fixture(), c = f.challenge(f.operator, true, NOW);
  assert.equal(f.accept(f.operator, c, posture, sig(f, c), NOW), true);
  const queued = f.challenge(f.operator, true, NOW);
  f.device.grant = false;
  assert.equal(f.review(f.admin, NOW), null);
  assert.equal(f.accept(f.operator, queued, posture, sig(f, queued), NOW), false);
  f.revoke();
  f.device.grant = true;
  assert.equal(f.review(f.admin, NOW), null);
  assert.equal(f.accept(f.operator, queued, posture, sig(f, queued), NOW), false);
});
