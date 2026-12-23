// Isolated protocol proof. No route, coordinates, network, or persistent location data.
// Fixture keys are ephemeral test keys, never release certificates or production trust anchors.
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

const NOW = 10000;
const PURPOSE = "corporate equipment recovery";
const TENANT = "fixture-tenant";
const ASSET = "fixture-asset";
const OPERATOR = "fixture-operator";
const RECIPIENT = "fixture-authorized-asset-admin";
const MAX_LEASE = 300_000;
const bytes = (c) => Buffer.from(JSON.stringify([
  "shield-enterprise-consent-v1", c.challenge, c.tenant, c.device, c.operator,
  c.keyId, c.purpose, c.recipient, c.issuedAt, c.expiresAt
]));

function fixture() {
  const key = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const rogue = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  // Trusted registry and local user verification are deliberately TEST ONLY.
  // Hardware attestation, certificate identity, MDM ownership and local user verification
  // must be independently checked in production before this registry could be populated.
  const enrolled = { tenant: TENANT, device: ASSET, operator: OPERATOR, corporate: true,
    trustedLocalVerifier: true, keyId: "fixture-device-key", publicKey: key.publicKey, revoked: false };
  const registry = new Map([[ASSET, enrolled]]);
  let grant = true;
  const challenges = new Map();
  const leases = new Map();
  const isEligible = d => Boolean(grant && d?.corporate && !d.revoked && d.trustedLocalVerifier);
  const local = { kind: "fixture-verified-local-operator", device: ASSET, operator: OPERATOR };
  const admin = { kind: "fixture-asset-admin", tenant: TENANT, subject: RECIPIENT };
  function context(auth, device) {
    const d = registry.get(device);
    return auth.kind === local.kind && auth.device === device && auth.operator === d?.operator &&
      isEligible(d) ? d : null;
  }
  function challenge(auth, recipient, now, duration) {
    const d = context(auth, auth.device);
    if (!d || recipient !== RECIPIENT || !Number.isSafeInteger(duration) || duration <= 0 || duration > MAX_LEASE)
      return null;
    const c = Object.freeze({ challenge: randomUUID(), tenant: d.tenant, device: d.device,
      operator: d.operator, keyId: d.keyId, purpose: PURPOSE, recipient,
      issuedAt: now, expiresAt: now + duration });
    challenges.set(c.challenge, c);
    return c;
  }
  function confirm(auth, c, proof, now) {
    const d = context(auth, c.device);
    const original = challenges.get(c.challenge);
    if (!d || !original || !bytes(c).equals(bytes(original)) || d.keyId !== c.keyId ||
      now < c.issuedAt || now >= c.expiresAt || leases.get(d.device)?.expiresAt > now ||
      !verify("sha256", bytes(original), d.publicKey, proof)) return null;
    // In the future these two operations must be one storage transaction, bound to revocation.
    challenges.delete(c.challenge);
    const lease = Object.freeze({ ...original, state: "locally-approved" });
    leases.set(d.device, lease);
    return lease;
  }
  function read(auth, device, now) {
    const d = registry.get(device), l = leases.get(device);
    if (!isEligible(d) || !l || d.keyId !== l.keyId || l.expiresAt <= now) {
      leases.delete(device);
      return null;
    }
    if (auth.kind !== admin.kind || auth.tenant !== l.tenant || auth.subject !== l.recipient) return null;
    return { state: l.state, expiresAt: l.expiresAt };
  }
  function stop(auth, device) {
    if (!context(auth, device)) return false;
    // Invalidates both currently shared status and all pending receipts for this device.
    for (const [nonce, c] of challenges) if (c.device === device) challenges.delete(nonce);
    return leases.delete(device);
  }
  return { key, rogue, enrolled, registry, local, admin, challenge, confirm, read, stop,
    disable: () => { grant = false; challenges.clear(); leases.clear(); } };
}
const signed = (f, c, key = f.key.privateKey) => sign("sha256", bytes(c), key);
const begin = f => f.challenge(f.local, RECIPIENT, NOW, 60000);

test("only independently verified local context can initiate; admin and bearer cannot", () => {
  const f = fixture();
  for (const a of [f.admin, { kind: "legacy-device-bearer", device: ASSET, operator: OPERATOR },
    { ...f.local, operator: "other" }, { ...f.local, device: "other" }])
    assert.equal(f.challenge(a, RECIPIENT, NOW, 60000), null);
  assert.equal(f.challenge(f.local, "unauthorized-recipient", NOW, 60000), null);
  assert.equal(f.challenge(f.local, RECIPIENT, NOW, MAX_LEASE + 1), null);
});
test("personal, unsigned/unverified or revoked assets and missing grant cannot initiate", () => {
  const f = fixture();
  for (const [field, value] of [["corporate", false], ["trustedLocalVerifier", false], ["revoked", true]]) {
    const original = f.enrolled[field];
    f.enrolled[field] = value;
    assert.equal(begin(f), null);
    f.enrolled[field] = original;
  }
  f.disable();
  assert.equal(begin(f), null);
});
test("signature is bound to registered device public key and immutable challenge", () => {
  const f = fixture(), c = begin(f);
  assert.equal(f.confirm(f.local, c, signed(f, c, f.rogue.privateKey), NOW), null);
  for (const [field, value] of [["recipient", "other"], ["tenant", "other"], ["operator", "other"],
    ["device", "other"], ["purpose", "routine monitoring"], ["expiresAt", c.expiresAt + 1]]) {
    const changed = { ...c, [field]: value };
    assert.equal(f.confirm(f.local, changed, signed(f, changed), NOW), null);
  }
  assert.equal(f.confirm(f.admin, c, signed(f, c), NOW), null);
  assert.ok(f.confirm(f.local, c, signed(f, c), NOW));
});
test("receipt consumes nonce, no overlapping or expired lease, audience is exact", () => {
  const f = fixture(), c = begin(f);
  assert.equal(f.confirm(f.local, c, signed(f, c), NOW - 1), null);
  assert.ok(f.confirm(f.local, c, signed(f, c), NOW));
  assert.equal(f.confirm(f.local, c, signed(f, c), NOW), null);
  const next = begin(f);
  assert.equal(f.confirm(f.local, next, signed(f, next), NOW), null);
  assert.deepEqual(f.read(f.admin, ASSET, NOW), { state: "locally-approved", expiresAt: c.expiresAt });
  assert.equal(f.read({ ...f.admin, tenant: "other" }, ASSET, NOW), null);
  assert.equal(f.read({ ...f.admin, subject: "other" }, ASSET, NOW), null);
  assert.equal(f.read(f.admin, ASSET, c.expiresAt), null);
  assert.equal(f.confirm(f.local, next, signed(f, next), next.expiresAt), null);
});
test("local stop invalidates pending challenges; grant and enrollment revocation remove visibility", () => {
  for (const revoke of [f => f.stop(f.local, ASSET), f => f.disable(), f => { f.enrolled.revoked = true; },
    f => { f.enrolled.keyId = "rotated"; }]) {
    const f = fixture(), c = begin(f);
    assert.ok(f.confirm(f.local, c, signed(f, c), NOW));
    const pending = begin(f);
    revoke(f);
    assert.equal(f.read(f.admin, ASSET, NOW), null);
    assert.equal(f.confirm(f.local, pending, signed(f, pending), NOW), null);
  }
});
