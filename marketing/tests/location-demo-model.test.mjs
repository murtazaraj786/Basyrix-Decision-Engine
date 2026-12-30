import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DEMO_CLOCK, DEMO_BOUNDS, getDemoWorkspace, deviceFix, ageText, matchesSearch,
  point,ring,featureCollection,eligibleTrail,trailLine,
} from "../public/location-demo/workspace-model.mjs";

test("families and managed equipment have disjoint fixtures and sensitive coordinates are absent for paused devices",() => {
  const family = getDemoWorkspace("family");
  const enterprise = getDemoWorkspace("enterprise");
  assert.equal(family.devices.every(d => d.id.startsWith("family-")),true);
  assert.equal(enterprise.devices.every(d => d.id.startsWith("enterprise-")),true);
  assert.equal(enterprise.place,undefined);
  assert.equal(family.devices.every(d => eligibleTrail("family",d).length === 0),true);
  assert.equal(deviceFix(family.devices[1]),null);
  assert.equal(deviceFix(family.devices[2]),null);
  assert.equal(deviceFix(enterprise.devices[2]),null);
  assert.throws(() => getDemoWorkspace("constructor"));
});
test("stale, future, invalid and out-of-demo fixes are never rendered",() => {
  const { fix } = getDemoWorkspace("family").devices[0];
  const sample = (updates,state="sharing") => ({ state,fix:{ ...fix,...updates } });
  assert.equal(deviceFix(sample({time:DEMO_CLOCK-86_400_000})),null);
  assert.equal(deviceFix(sample({time:DEMO_CLOCK+1})),null);
  assert.equal(deviceFix(sample({lat:NaN})),null);
  assert.equal(deviceFix(sample({metres:0})),null);
  assert.equal(deviceFix(sample({metres:2001})),null);
  assert.equal(deviceFix(sample({lat:-60})),null);
  assert.equal(deviceFix(sample({lng:DEMO_BOUNDS[1][0]+0.1})),null);
  assert.equal(deviceFix(sample({},"paused")),null);
  assert.equal(deviceFix(sample({})).lat,fix.lat);
});
test("replay is sorted, scoped to managed equipment and ignores bad points",() => {
  const d = getDemoWorkspace("enterprise").devices[0];
  const original = [...d.trail];
  d.trail.reverse();
  d.trail.push({lng:999,lat:1000,metres:0,time:DEMO_CLOCK});
  const trail = eligibleTrail("enterprise",d);
  assert.deepEqual(trail,original);
  assert.equal(trailLine(trail).geometry.coordinates.length,trail.length);
  assert.equal(trailLine([trail[0]]),null);
  assert.deepEqual(eligibleTrail("family",d),[]);
  assert.deepEqual(eligibleTrail("enterprise",{...d,state:"paused"}),[]);
});
test("map layers are standard GeoJSON, with a closed meter-scaled accuracy polygon",() => {
  const { fix } = getDemoWorkspace("enterprise").devices[0];
  const circle = ring(fix);
  const coords = circle.geometry.coordinates[0];
  assert.deepEqual(coords[0],coords.at(-1));
  assert.equal(coords.length,65);
  assert.equal(Math.round((coords[16][1]-fix.lat)*111132),fix.metres);
  assert.deepEqual(point(fix).geometry.coordinates,[fix.lng,fix.lat]);
  assert.equal(featureCollection([circle]).features.length,1);
});
test("lookup is case-insensitive without searching coordinates and does not change fixtures",() => {
  const ws = getDemoWorkspace("family");
  assert.equal(matchesSearch(ws.devices[0],"  PARK  "),true);
  assert.equal(matchesSearch(ws.devices[1],"tag"),true);
  assert.equal(matchesSearch(ws.devices[0],"51.4755"),false);
  assert.equal(ageText(DEMO_CLOCK-120000),"2 min ago");
  assert.equal(ageText(DEMO_CLOCK-3600000),"1 hour ago");
  assert.equal(ageText(DEMO_CLOCK+1),"Time not available");
  ws.devices[0].fix.lat = 0;
  assert.notEqual(getDemoWorkspace("family").devices[0].fix.lat,0);
});
