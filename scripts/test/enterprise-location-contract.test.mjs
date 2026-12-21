// Synthetic acceptance contract, deliberately not imported by a deployed service.
import assert from "node:assert/strict";
import test from "node:test";

const mayRead = ({ enabled, now, actor, device, policy, grant }) =>
  enabled === true &&
  actor.kind === "verified-session" &&
  actor.pending === false &&
  actor.tenant === device.tenant &&
  actor.permissions.includes("enterprise.location.read") &&
  actor.deviceScope.includes(device.id) &&
  device.organization === true &&
  device.enrolled === true &&
  device.revoked === false &&
  policy.tenant === device.tenant &&
  policy.locationAllowed === true &&
  grant.tenant === device.tenant &&
  grant.deviceId === device.id &&
  grant.nativeVerified === true &&
  grant.visibleOptIn === true &&
  grant.paused === false &&
  grant.revoked === false &&
  Number.isFinite(grant.expiresAt) &&
  grant.expiresAt > now;

const fixture = () => ({
  enabled: false, now: 1_000,
  actor: { kind: "verified-session", pending: false, tenant: "a", permissions: ["enterprise.location.read"], deviceScope: ["one"] },
  device: { tenant: "a", id: "one", organization: true, enrolled: true, revoked: false },
  policy: { tenant: "a", locationAllowed: true },
  grant: { tenant: "a", deviceId: "one", nativeVerified: true, visibleOptIn: true, paused: false, revoked: false, expiresAt: 2_000 },
});

test("enterprise location denies requests by default", () => {
  assert.equal(mayRead(fixture()), false);
  assert.equal(mayRead({ ...fixture(), enabled: true }), true);
});

test("enterprise location rejects cross-tenant and out-of-scope reads", () => {
  for (const [part, override] of [
    ["actor", { tenant: "b" }], ["actor", { deviceScope: ["two"] }],
    ["policy", { tenant: "b" }], ["grant", { tenant: "b" }], ["grant", { deviceId: "two" }],
    ["device", { organization: false }], ["device", { enrolled: false }],
  ]) {
    const val = { ...fixture(), enabled: true };
    Object.assign(val[part], override);
    assert.equal(mayRead(val), false, part + JSON.stringify(override));
  }
});

test("enrollment or administrative access alone is not location consent", () => {
  for (const [part, override] of [
    ["actor", { permissions: ["tenant_admin"] }], ["actor", { pending: true }],
    ["actor", { kind: "device-bearer" }], ["policy", { locationAllowed: false }],
    ["grant", { nativeVerified: false }], ["grant", { visibleOptIn: false }],
  ]) {
    const val = { ...fixture(), enabled: true };
    Object.assign(val[part], override);
    assert.equal(mayRead(val), false, part + JSON.stringify(override));
  }
});

test("device revocation, consent pause, revocation and expiration fail closed", () => {
  for (const [part, override] of [
    ["device", { revoked: true }], ["grant", { paused: true }],
    ["grant", { revoked: true }], ["grant", { expiresAt: 1_000 }],
    ["grant", { expiresAt: Infinity }], ["grant", { expiresAt: undefined }],
  ]) {
    const val = { ...fixture(), enabled: true };
    Object.assign(val[part], override);
    assert.equal(mayRead(val), false, part + JSON.stringify(override));
  }
});
