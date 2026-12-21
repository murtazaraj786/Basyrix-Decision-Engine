// Isolated, synthetic fixtures. Every position is fictional and set in public locations.
export const DEMO_CLOCK = Date.parse("2026-12-21T10:30:00Z");
export const DEMO_BOUNDS = [[-0.044, 51.466], [0.061, 51.527]];
export const DEMO_CENTRE = [0.003, 51.484];
const minute = 60_000;
const sample = (lng, lat, minutesAgo, metres) => ({
  lng, lat, metres, time: DEMO_CLOCK - minutesAgo * minute,
});
const eastTrail = [
  sample(-0.0325, 51.5011, 120, 19), sample(-0.0278, 51.5021, 98, 16),
  sample(-0.0217, 51.5027, 76, 14), sample(-0.0168, 51.5038, 54, 26),
  sample(-0.0143, 51.5047, 28, 12), sample(-0.0102, 51.5044, 4, 18),
];
const views = {
  family: {
    title: "Family safety", scope: "Demo family circle", description: "Find the latest point a device has chosen to share. Family mode does not keep a route history.",
    devices: [
      { id:"family-1", name:"Park walk tag", detail:"Location sharing on", state:"sharing", fix:sample(0.0011,51.4755,2,23) },
      { id:"family-2", name:"Day bag tag", detail:"No recent location", state:"offline", seen:DEMO_CLOCK - 26 * 60 * minute },
      { id:"family-3", name:"Family phone", detail:"Sharing paused by owner", state:"paused" },
    ],
    place: { name:"Sample meeting area", lng:0.0019, lat:51.4772, metres:180 },
  },
  enterprise: {
    title: "Managed devices", scope: "Demo enterprise tenant", description: "See managed equipment in its own workspace. The example route is simulated, not a record of someone’s commute.",
    devices: [
      { id:"enterprise-1", name:"Dock office tablet", detail:"Managed tablet", state:"sharing", fix:eastTrail.at(-1), trail:eastTrail },
      { id:"enterprise-2", name:"Service kit 04", detail:"Managed tracker", state:"sharing", fix:sample(0.0026,51.5017,31,37) },
      { id:"enterprise-3", name:"Stockroom laptop", detail:"No location permission", state:"unavailable" },
    ],
  },
};
export const MODES = Object.freeze(Object.keys(views));
export function getDemoWorkspace(mode) {
  if (!MODES.includes(mode)) throw new RangeError("Unknown demo workspace");
  return structuredClone(views[mode]);
}
export function deviceFix(device, now = DEMO_CLOCK) {
  if (device?.state !== "sharing" || !device.fix) return null;
  const { lng,lat,metres,time } = device.fix;
  if (![lng,lat,metres,time,now].every(Number.isFinite) ||
      lng < DEMO_BOUNDS[0][0] || lng > DEMO_BOUNDS[1][0] ||
      lat < DEMO_BOUNDS[0][1] || lat > DEMO_BOUNDS[1][1] ||
      metres < 1 || metres > 2000 || time > now || now - time >= 24 * 60 * minute) return null;
  return { lng,lat,metres,time };
}
export function ageText(time, now = DEMO_CLOCK) {
  if (!Number.isFinite(time) || time > now) return "Time not available";
  const mins = Math.floor((now - time) / minute);
  if (!mins) return "Just now";
  if (mins < 60) return mins + " min ago";
  const hours = Math.floor(mins/60);
  return hours + (hours === 1 ? " hour ago" : " hours ago");
}
export function matchesSearch(device, query) {
  return (device.name+" "+device.detail).toLowerCase().includes(query.trim().toLowerCase());
}
export function point(fix, props={}) {
  return { type:"Feature", properties:props, geometry:{ type:"Point", coordinates:[fix.lng,fix.lat] } };
}
export function ring(fix) {
  const latScale = 111_132;
  const lngScale = 111_320 * Math.cos(fix.lat * Math.PI/180);
  const coordinates = Array.from({length:64}, (_, i) => {
    const turn = i * 2 * Math.PI / 64;
    return [fix.lng + Math.cos(turn)*fix.metres/lngScale, fix.lat + Math.sin(turn)*fix.metres/latScale];
  });
  coordinates.push(coordinates[0]);
  return { type:"Feature", properties:{}, geometry:{ type:"Polygon", coordinates:[coordinates] } };
}
export function featureCollection(features=[]) {
  return { type:"FeatureCollection", features };
}
export function eligibleTrail(mode, device) {
  if (mode !== "enterprise" || !deviceFix(device) || !Array.isArray(device.trail)) return [];
  return device.trail.map(fix => deviceFix({ state:"sharing", fix })).filter(Boolean).sort((a,b) => a.time-b.time);
}
export function trailLine(trail) {
  return trail.length < 2 ? null : { type:"Feature", properties:{}, geometry:{
    type:"LineString", coordinates:trail.map(p => [p.lng,p.lat]),
  }};
}
