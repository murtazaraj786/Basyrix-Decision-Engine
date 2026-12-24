const ORIGIN = "https://spyshield.basyrix.com";
const MAX_SESSION_MS = 300000;
const FIRST_FIX_MS = 30000;
const FIX_MAX_AGE_MS = 20000;
const R = 111195;
const $ = (id) => document.getElementById(id);
const startButton = $("start"), stopButton = $("stop"), canvas = $("map");
const context = canvas.getContext("2d");
const zooms = [$("zoom-out"), $("zoom-in")];
const profiles = {
  mauritius: { min: 125, initial: 500, max: 8000, title: "Offline Mauritius streets" },
  uk: { min: 8000, initial: 32000, max: 512000, title: "Offline UK and Ireland overview · major roads, not streets" },
  world: { min: 16000, initial: 128000, max: 1024000, title: "Offline worldwide overview · major roads, not streets" },
  grid: { min: 125, initial: 500, max: 8000, title: "" },
};
let session = null, fix = null, originPoint = null, pack = [], scale = 500;
let catalogue = {}, region = profiles.mauritius, packReady = false, generation = 0;

function authorizedPage() {
  return window.top === window && window.isSecureContext &&
    location.origin === ORIGIN && location.pathname === "/my-location" && !location.search;
}

function boundedFix(position) {
  const { latitude: lat, longitude: lon, accuracy } = position?.coords || {};
  const stamp = position?.timestamp, age = Date.now() - stamp;
  return [lat, lon, accuracy, stamp].every(Number.isFinite) && Math.abs(lat) <= 90 &&
    Math.abs(lon) <= 180 && accuracy >= 0 && accuracy <= 1000000 && age >= -1000 &&
    age <= FIX_MAX_AGE_MS ? { lat, lon, accuracy, stamp } : null;
}

function activePage() {
  return authorizedPage() && !document.hidden && document.hasFocus();
}

function stop(message = "Location is off. Position cleared.") {
  const old = session;
  session = fix = originPoint = null;
  if (old) {
    clearInterval(old.timer);
    if (old.id !== null) navigator.geolocation.clearWatch(old.id);
    old.permission?.removeEventListener("change", old.permissionChanged);
  }
  startButton.disabled = !authorizedPage() || !packReady;
  stopButton.disabled = true;
  $("time").hidden = true;
  $("time").textContent = "";
  $("readings").hidden = true;
  for (const id of ["position", "accuracy", "distance"]) $(id).textContent = "";
  $("status").textContent = message;
  draw();
}

function check(current) {
  if (session !== current) return false;
  const elapsed = Math.max(performance.now() - current.started, Date.now() - current.wall);
  if (!activePage() || elapsed >= MAX_SESSION_MS ||
      (!fix && elapsed >= FIRST_FIX_MS) || (fix && Date.now() - fix.stamp > FIX_MAX_AGE_MS)) {
    stop(!activePage() ? "Location stopped when the tab lost focus. Position cleared." :
      elapsed >= MAX_SESSION_MS ? "Five-minute session ended. Position cleared." :
      "No fresh position. Location stopped and cleared.");
    return false;
  }
  $("time").textContent = Math.ceil((MAX_SESSION_MS - elapsed) / 1000) + " s remaining";
  return true;
}

function start() {
  if (session || !packReady || !activePage()) return;
  if (!navigator.geolocation) { stop("Location is unavailable in this browser."); return; }
  const current = { id: null, started: performance.now(), wall: Date.now(), timer: null, permission: null };
  session = current;
  startButton.disabled = true;
  stopButton.disabled = false;
  $("time").hidden = false;
  $("status").textContent = "Location active · waiting for a fresh position.";
  check(current);
  current.timer = setInterval(() => check(current), 200);
  try {
    const id = navigator.geolocation.watchPosition((position) => {
      if (!check(current)) return;
      const next = boundedFix(position);
      if (!next) { stop("No usable fresh position. Location stopped and cleared."); return; }
      if (next.stamp < current.wall || (fix && next.stamp < fix.stamp)) return;
      originPoint ??= next;
      fix = next;
      $("status").textContent = "Location active · visible only on this device.";
      $("position").textContent = next.lat.toFixed(5) + ", " + next.lon.toFixed(5);
      $("accuracy").textContent = "±" + Math.round(next.accuracy) + " m";
      $("distance").textContent = Math.round(distance(originPoint, next)) + " m";
      $("readings").hidden = false;
      draw();
    }, (error) => {
      if (session !== current) return;
      stop(error?.code === 1 ? "Location permission denied or revoked. Position cleared." :
        "Location provider unavailable or timed out. Position cleared.");
    }, { enableHighAccuracy: true, maximumAge: 0, timeout: 20000 });
    if (session === current) current.id = id;
    else navigator.geolocation.clearWatch(id);
  } catch {
    stop("Could not start location. Position cleared.");
  }
  navigator.permissions?.query({ name: "geolocation" }).then((permission) => {
    if (session !== current) return;
    current.permission = permission;
    current.permissionChanged = () => {
      if (session === current && permission.state !== "granted") {
        stop("Location permission changed. Position cleared.");
      }
    };
    permission.addEventListener("change", current.permissionChanged);
    if (permission.state === "denied") current.permissionChanged();
  }).catch(() => {});
}

function distance(a, b) {
  const rad = Math.PI / 180;
  const h = Math.sin((b.lat - a.lat) * rad / 2) ** 2 +
    Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin((b.lon - a.lon) * rad / 2) ** 2;
  return 12742000 * Math.asin(Math.sqrt(Math.min(1, h)));
}

function draw() {
  const w = canvas.clientWidth, h = canvas.clientHeight;
  const px = Math.min(devicePixelRatio || 1, 2);
  if (canvas.width !== Math.round(w * px) || canvas.height !== Math.round(h * px)) {
    canvas.width = Math.round(w * px); canvas.height = Math.round(h * px);
  }
  context.setTransform(px, 0, 0, px, 0, 0);
  context.fillStyle = "#101923"; context.fillRect(0, 0, w, h);
  const reading = fix;
  $("map-empty").hidden = Boolean(reading);
  zooms[0].disabled = !reading || scale >= region.max;
  zooms[1].disabled = !reading || scale <= region.min;
  if (!reading || !w || !h) { $("coverage").textContent = "No current position"; return; }

  const cx = w / 2, cy = h / 2, ppm = Math.min(w, h) / (scale * 2);
  const gridStep = scale <= 250 ? 50 : scale <= 1000 ? 100 : scale <= 4000 ? 500 :
    scale <= 8000 ? 1000 : scale <= 32000 ? 5000 : scale <= 128000 ? 20000 : 100000;
  const step = gridStep * ppm;
  const cos = Math.max(.01, Math.cos(reading.lat * Math.PI / 180));
  const latRange = cy / ppm / R * 100000, lonRange = cx / ppm / R * 100000 / cos;
  const la = reading.lat * 100000, lo = reading.lon * 100000;
  const colors = ["#427fa4", "#557188", "#7590a6", "#d1c094", "#f4c36b"];
  const labels = [];
  let roads = 0;
  context.beginPath();
  for (let x = cx % step; x < w; x += step) { context.moveTo(x, 0); context.lineTo(x, h); }
  for (let y = cy % step; y < h; y += step) { context.moveTo(0, y); context.lineTo(w, y); }
  context.lineWidth = 1; context.strokeStyle = "#273848"; context.stroke();
  for (const road of pack) {
    const overlapsLon = (lon) => road.minLon <= lon + lonRange && road.maxLon >= lon - lonRange;
    if (road.minLat > la + latRange || road.maxLat < la - latRange ||
        ![lo, lo + 36000000, lo - 36000000].some(overlapsLon) ||
        (region === profiles.mauritius && road.kind === 1 && scale >= 4000)) continue;
    ++roads;
    context.beginPath();
    let lastX = null;
    for (let i = 0; i < road.points.length; i += 2) {
      const east = ((road.points[i + 1] - lo + 54000000) % 36000000) - 18000000;
      const x = cx + east / 100000 * R * cos * ppm;
      const y = cy - (road.points[i] - la) / 100000 * R * ppm;
      if (lastX === null || Math.abs(x - lastX) > ppm * 10000000) context.moveTo(x, y);
      else context.lineTo(x, y);
      lastX = x;
      if (i === (road.points.length >>> 2) * 2 && road.name && scale <= 1000 &&
          labels.length < 12 && x > 8 && x < w - 80 && y > 24 && y < h - 38 &&
          !labels.some(l => l.name === road.name || (Math.abs(x - l.x) < 90 && Math.abs(y - l.y) < 15))) {
        labels.push({ x, y, name: road.name });
      }
    }
    context.strokeStyle = colors[road.kind]; context.lineWidth = [1, 1, 1.5, 2, 2.5][road.kind];
    context.stroke();
  }
  context.font = "11px system-ui";
  for (const l of labels) {
    const name = l.name.slice(0, 22);
    context.fillStyle = "#101923"; context.fillRect(l.x - 2, l.y - 11, context.measureText(name).width + 4, 14);
    context.fillStyle = "#d6e9f8"; context.fillText(name, l.x, l.y);
  }
  const radius = Math.min(Math.hypot(w, h), reading.accuracy * ppm);
  context.beginPath(); context.arc(cx, cy, radius, 0, 2 * Math.PI);
  context.fillStyle = "#37c3ec30"; context.fill();
  context.strokeStyle = "#37c3ec"; context.lineWidth = 1.5; context.stroke();
  context.beginPath(); context.arc(cx, cy, 6, 0, 2 * Math.PI);
  context.fillStyle = "#37c3ec"; context.fill(); context.strokeStyle = "#fff"; context.stroke();
  context.fillStyle = "#d6e9f8"; context.fillText("N ↑", w - 29, 17);
  context.fillText(gridStep >= 1000 ? gridStep / 1000 + " km" : gridStep + " m", 11, h - 19);
  context.fillRect(11, h - 15, step, 2);
  $("coverage").textContent = roads ? region.title + " · accuracy shown as a circle." :
    "Coordinate grid · no offline roads or coastline at this zoom.";
}

async function unpack({ bytes, lines }) {
  if (typeof DecompressionStream !== "function" || typeof bytes !== "string" || bytes.length > 2700000) return [];
  const zipped = Uint8Array.from(atob(bytes), (c) => c.charCodeAt(0));
  const reader = new Blob([zipped]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 8000000) { await reader.cancel(); return []; }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const raw = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { raw.set(c, off); off += c.length; }
  const d = new DataView(raw.buffer), dec = new TextDecoder("utf-8", { fatal: true });
  let p = 0, pointsCount = 0;
  const byte = () => d.getUint8(p++);
  const u16 = () => { const v = d.getUint16(p); p += 2; return v; };
  const i32 = () => { const v = d.getInt32(p); p += 4; return v; };
  const delta = () => {
    let n = 0;
    for (let shift = 0; shift <= 28; shift += 7) {
      const b = byte();
      if (shift === 28 && (b & 240)) throw new Error("Invalid delta");
      n |= (b & 127) << shift;
      if (!(b & 128)) return (n >>> 1) ^ -(n & 1);
    }
    throw new Error("Invalid delta");
  };
  if (i32() !== 0x42524d31) throw new Error("Invalid road pack");
  const count = i32();
  if (count < 1 || count > 100000 || count !== lines) throw new Error("Invalid road count");
  const records = [];
  for (let r = 0; r < count; r++) {
    const kind = byte(), len = u16(), n = u16();
    if (kind > 4 || len > 96 || p + len > raw.length || n < 2 ||
        (pointsCount += n) > 2000000) throw new Error("Invalid road record");
    const name = dec.decode(raw.subarray(p, p + len)).replace(/\p{C}/gu, "");
    p += len;
    let lat = i32(), lon = i32(), minLat = lat, maxLat = lat, minLon = lon, maxLon = lon;
    const points = new Int32Array(n * 2);
    for (let i = 0; i < n; i++) {
      if (i) { lat += delta(); lon += delta(); }
      if (Math.abs(lat) > 9000000 || Math.abs(lon) > 18000000) throw new Error("Invalid point");
      points[i * 2] = lat; points[i * 2 + 1] = lon;
      minLat = Math.min(minLat, lat); maxLat = Math.max(maxLat, lat);
      minLon = Math.min(minLon, lon); maxLon = Math.max(maxLon, lon);
    }
    records.push({ kind, name, points, minLat, maxLat, minLon, maxLon });
  }
  if (p !== raw.length) throw new Error("Trailing road data");
  return records.sort((a, b) => a.kind - b.kind);
}

async function selectPack(id) {
  if (!Object.hasOwn(profiles, id)) return;
  const previous = ++generation;
  packReady = false;
  stop("Location is off. Position cleared.");
  region = profiles[id];
  scale = region.initial;
  pack = [];
  const raw = catalogue[id];
  let roads = [];
  if (raw) {
    try { roads = await unpack(raw); } catch { /* A missing pack leaves the coordinate grid. */ }
  }
  if (previous !== generation) return;
  pack = roads;
  packReady = true;
  if (id !== "grid" && !roads.length) $("status").textContent = "Selected map unavailable. GPS can still use the coordinate grid.";
  startButton.disabled = false;
  draw();
}

if (authorizedPage() && context) {
  startButton.addEventListener("click", (event) => { if (event.isTrusted) start(); });
  stopButton.addEventListener("click", () => stop());
  zooms[0].addEventListener("click", () => { scale = Math.min(scale * 2, region.max); draw(); });
  zooms[1].addEventListener("click", () => { scale = Math.max(scale / 2, region.min); draw(); });
  const exit = () => { if (session) stop("Location stopped when the tab lost focus. Position cleared."); };
  window.addEventListener("blur", exit);
  window.addEventListener("pagehide", exit);
  document.addEventListener("freeze", exit);
  document.addEventListener("visibilitychange", () => { if (document.hidden) exit(); });
  new ResizeObserver(draw).observe(canvas);
  draw();
  const selector = $("map-pack");
  selector.addEventListener("change", () => { void selectPack(selector.value); });
  // All public packs arrive in the same initial asset, regardless of device location
  // or later selections. We decompress only the chosen public pack in memory.
  import("./location-roads.generated.js").then(({ default: input }) => { catalogue = input; })
    .catch(() => {}).finally(() => {
      selector.disabled = false;
      void selectPack(selector.value);
    });
} else {
  $("status").textContent = "Open the secure Shield location page in its own tab to use this map.";
}
