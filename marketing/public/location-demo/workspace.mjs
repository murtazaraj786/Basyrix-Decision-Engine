import {
  DEMO_BOUNDS, DEMO_CENTRE, getDemoWorkspace, deviceFix, ageText, matchesSearch,
  point, ring, featureCollection, eligibleTrail, trailLine,
} from "./workspace-model.mjs";

const $ = id => document.getElementById(id);
const selectedModeButtons = [$("family-mode"), $("enterprise-mode")];
const mapState = { map:null, ready:false };
let mode = "family";
let workspace = getDemoWorkspace(mode);
let selectedId = workspace.devices[0].id;
let searchText = "";
let routeIndex = null;
let timer = null;

const status = {
  sharing:"Latest shared point", offline:"No recent point",
  paused:"Sharing paused", unavailable:"No location permission",
};
const formatTime = new Intl.DateTimeFormat("en-GB", {
  day:"numeric", month:"short", hour:"2-digit", minute:"2-digit", timeZone:"UTC",
});
const create = (tag, body, kind) => {
  const node = document.createElement(tag);
  if (body) node.textContent = body;
  if (kind) node.className = kind;
  return node;
};
function appendTime(parent, value) {
  const when = create("time", formatTime.format(value) + " UTC");
  when.dateTime = new Date(value).toISOString();
  parent.append(when);
}
function visibleDevices() {
  return workspace.devices.filter(d => matchesSearch(d, searchText));
}
function selected() {
  return visibleDevices().find(d => d.id === selectedId);
}
function playbackPoints() {
  return eligibleTrail(mode,selected());
}
function stopPlayback() {
  clearInterval(timer);
  timer = null;
  $("play-button").textContent = "Play route";
}
function positionFor(device) {
  const points = playbackPoints();
  if (device?.id === selectedId && routeIndex !== null && points[routeIndex]) return points[routeIndex];
  return deviceFix(device);
}

function renderList({ preserveFocus = false } = {}) {
  const list = $("device-list");
  const devices = visibleDevices();
  list.replaceChildren();
  $("search-status").textContent = devices.length === 1 ? "1 device shown" : devices.length + " devices shown";
  devices.forEach(device => {
    const li = create("li");
    const button = create("button");
    button.type = "button";
    button.setAttribute("aria-pressed",String(device.id === selectedId));
    button.setAttribute("aria-controls","device-detail");
    const dot = create("i",null,"dot");
    dot.dataset.state = device.state;
    dot.setAttribute("aria-hidden","true");
    button.append(dot,create("b",device.name),create("small",device.detail));
    button.addEventListener("click", () => selectDevice(device.id,true));
    li.append(button);
    list.append(li);
    if (preserveFocus && selectedId === device.id) button.focus({preventScroll:true});
  });
  if (!devices.length) {
    const empty = create("li",null,"devices-head");
    empty.append(create("p","No devices match your search.","muted"));
    list.append(empty);
  }
}
function renderDetails() {
  const pane = $("device-detail");
  const device = selected();
  const fix = deviceFix(device);
  pane.replaceChildren();
  if (!device) {
    pane.append(create("h3","No device selected"),create("p","Select a device to see what is available.","muted"));
    return;
  }
  pane.append(create("h3",device.name),create("p",status[device.state],"muted"));
  const pairs = create("dl");
  function field(key,value) {
    pairs.append(create("dt",key));
    const dd = create("dd");
    if (typeof value === "number") appendTime(dd,value);
    else dd.textContent = value;
    pairs.append(dd);
  }
  if (fix) {
    field("Updated",ageText(fix.time));
    field("Sample time",fix.time);
    field("Accuracy","About "+fix.metres+" m");
    field("Coordinates",fix.lat.toFixed(5) + ", " + fix.lng.toFixed(5));
  } else if (device.seen) {
    field("Last seen",ageText(device.seen));
    field("Position","Not available");
  } else {
    field("Position","Not available");
  }
  pane.append(pairs);
}
function renderPlayback() {
  const points = playbackPoints();
  const control = $("waypoint");
  $("playback").hidden = points.length < 2;
  if (points.length < 2) return;
  const idx = routeIndex ?? points.length-1;
  control.max = String(points.length-1);
  control.value = String(idx);
  const report = "Point "+(idx+1)+" of "+points.length+" · "+formatTime.format(points[idx].time)+" UTC";
  $("waypoint-status").textContent = report;
  control.setAttribute("aria-valuetext",report);
}
function renderMap() {
  const pos = positionFor(selected());
  $("recenter").disabled = !mapState.ready || !pos;
  $("place-key").hidden = !workspace.place;
  $("point-key").textContent = routeIndex === null ? "Last shared point" : "Selected replay point";
  if (!mapState.ready) return;
  const devices = visibleDevices();
  const route = trailLine(playbackPoints());
  const markers = devices.map(device => {
    const fix = positionFor(device);
    return fix ? point(fix,{ device:device.id, active:device.id===selectedId ? 1 : 0 }) : null;
  }).filter(Boolean);
  mapState.map.getSource("sample-devices").setData(featureCollection(markers));
  mapState.map.getSource("sample-accuracy").setData(featureCollection(pos ? [ring(pos)] : []));
  mapState.map.getSource("sample-route").setData(featureCollection(route ? [route] : []));
  mapState.map.getSource("sample-place").setData(featureCollection(workspace.place ? [ring(workspace.place)] : []));
}
function recenter() {
  const fix = positionFor(selected());
  if (!fix || !mapState.ready) return;
  const opts = { center:[fix.lng,fix.lat], zoom:Math.max(mapState.map.getZoom(),15.7) };
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) mapState.map.jumpTo(opts);
  else mapState.map.easeTo({...opts,duration:300});
}
function frameRoute(points) {
  if (!mapState.ready || points.length < 2) return;
  const west = Math.min(...points.map(p=>p.lng));
  const east = Math.max(...points.map(p=>p.lng));
  const south = Math.min(...points.map(p=>p.lat));
  const north = Math.max(...points.map(p=>p.lat));
  const padding = mapState.map.getContainer().clientWidth < 520 ? 36 : 64;
  mapState.map.fitBounds([[west,south],[east,north]],{
    padding,maxZoom:15.7,duration:matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 320,
  });
}
function updateView() {
  renderDetails();
  renderPlayback();
  renderMap();
  renderCheckinPreview();
}
function selectDevice(id, preserveFocus = false) {
  if (!visibleDevices().some(d => d.id === id)) return;
  stopPlayback();
  routeIndex = null;
  selectedId = id;
  renderList({preserveFocus});
  updateView();
  recenter();
}
function setMode(next) {
  if (next === mode) return;
  stopPlayback();
  mode = next;
  workspace = getDemoWorkspace(mode);
  routeIndex = null;
  selectedId = workspace.devices[0].id;
  searchText = "";
  $("checkin-result").hidden = true;
  $("preview-checkin").setAttribute("aria-expanded","false");
  $("preview-checkin").textContent = "Preview a missed check-in";
  $("device-search").value = "";
  $("scope").textContent = workspace.scope;
  $("mode-title").textContent = workspace.title;
  $("mode-description").textContent = workspace.description;
  selectedModeButtons.forEach((button,i) => button.setAttribute("aria-pressed",String(i === (mode === "family" ? 0 : 1))));
  renderList();
  updateView();
  recenter();
}

function renderCheckinPreview() {
  const button = $("preview-checkin");
  const output = $("checkin-result");
  $("safety-preview").hidden = mode !== "family";
  if (output.hidden || mode !== "family") return;
  const device = selected();
  const fix = deviceFix(device);
  const text = fix
    ? device.name + ": the last shared point is " + ageText(fix.time) + " (accuracy about " + fix.metres + " m). It is not a live position."
    : (device ? device.name + ": there is no recent shared point." : "No sample device is selected.");
  output.replaceChildren(create("h4","Sample alert: check-in missed"),create("p",text,"muted"),create("p","No notification was sent. This does not monitor real devices.","muted"));
}
$("preview-checkin").addEventListener("click", () => {
  const output = $("checkin-result");
  output.hidden = !output.hidden;
  $("preview-checkin").setAttribute("aria-expanded",String(!output.hidden));
  $("preview-checkin").textContent = output.hidden ? "Preview a missed check-in" : "Hide check-in preview";
  renderCheckinPreview();
});
$("family-mode").addEventListener("click", () => setMode("family"));
$("enterprise-mode").addEventListener("click", () => setMode("enterprise"));
$("recenter").addEventListener("click",recenter);
$("device-search").addEventListener("input", event => {
  searchText = event.target.value;
  if (!selected()) selectedId = visibleDevices()[0]?.id ?? null;
  stopPlayback();
  routeIndex = null;
  renderList();
  updateView();
});
$("waypoint").addEventListener("input", event => {
  stopPlayback();
  if (routeIndex === null) frameRoute(playbackPoints());
  routeIndex = Number(event.target.value);
  renderPlayback();
  renderMap();
});
$("play-button").addEventListener("click", () => {
  if (timer !== null) return stopPlayback();
  const points = playbackPoints();
  if (!points.length) return;
  if (routeIndex === null || routeIndex >= points.length-1) routeIndex = 0;
  frameRoute(points);
  $("play-button").textContent = "Pause route";
  renderPlayback();
  renderMap();
  timer = setInterval(() => {
    if (routeIndex >= points.length-1) return stopPlayback();
    routeIndex += 1;
    renderPlayback();
    renderMap();
    if (routeIndex >= points.length-1) stopPlayback();
  },1000);
});
document.addEventListener("visibilitychange", () => {
  if (document.hidden) stopPlayback();
});

renderList();
updateView();

function fallback() {
  if (mapState.ready) return;
  $("map-message").hidden = false;
  $("map-message").textContent = "Street map unavailable. You can still inspect each sample device from the list.";
}
try {
  if (!globalThis.maplibregl?.supported?.() && !globalThis.maplibregl?.Map) throw new Error("Map library unavailable");
  const { Map, NavigationControl } = globalThis.maplibregl;
  const firstFix = deviceFix(selected());
  const startCentre = firstFix ? [firstFix.lng,firstFix.lat] : DEMO_CENTRE;
  const map = new Map({
    container:"map",
    style:"https://tiles.openfreemap.org/styles/liberty",
    center:startCentre,
    maxBounds:DEMO_BOUNDS,
    zoom:15.5,minZoom:13,maxZoom:18.5,
    attributionControl:false,dragRotate:false,pitchWithRotate:false,
    maxPitch:0,renderWorldCopies:false,
  });
  mapState.map = map;
  map.addControl(new NavigationControl({showCompass:false}),"top-right");
  map.keyboard.disableRotation();
  map.touchZoomRotate.disableRotation();
  map.on("error",fallback);
  map.once("load",() => {
    for (const name of ["sample-place","sample-route","sample-accuracy","sample-devices"]) {
      map.addSource(name,{type:"geojson",data:featureCollection()});
    }
    map.addLayer({
      id:"sample-place-fill",type:"fill",source:"sample-place",
      paint:{"fill-color":"#f59e0b","fill-opacity":0.1},
    });
    map.addLayer({
      id:"sample-place-outline",type:"line",source:"sample-place",
      paint:{"line-color":"#925600","line-width":1.5,"line-dasharray":[2,2]},
    });
    map.addLayer({
      id:"sample-accuracy-fill",type:"fill",source:"sample-accuracy",
      paint:{"fill-color":"#37c3ec","fill-opacity":0.2},
    });
    map.addLayer({
      id:"sample-accuracy-outline",type:"line",source:"sample-accuracy",
      paint:{"line-color":"#0f45a6","line-width":1.25,"line-opacity":0.8},
    });
    map.addLayer({
      id:"sample-route-line",type:"line",source:"sample-route",
      layout:{"line-join":"round","line-cap":"round"},
      paint:{"line-color":"#0f45a6","line-width":3,"line-opacity":0.78},
    });
    map.addLayer({
      id:"sample-markers",type:"circle",source:"sample-devices",
      paint:{
        "circle-radius":["case",["==",["get","active"],1],8,6],
        "circle-color":"#0f45a6","circle-stroke-width":2,"circle-stroke-color":"#f4f7fa",
      },
    });
    map.on("click","sample-markers", event => {
      const id = event.features?.[0]?.properties?.device;
      if (typeof id === "string") selectDevice(id);
    });
    map.on("mouseenter","sample-markers",()=>{map.getCanvas().style.cursor="pointer";});
    map.on("mouseleave","sample-markers",()=>{map.getCanvas().style.cursor="";});
    mapState.ready = true;
    $("map-message").hidden = true;
    renderMap();
    if (routeIndex !== null) frameRoute(playbackPoints());
    else recenter();
  });
  setTimeout(fallback,8000);
} catch {
  fallback();
}
