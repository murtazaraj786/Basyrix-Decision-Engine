import * as Cesium from "cesium";
import { installSymbols } from "./symbols.js";
import { parseCommand } from "./commands.js";
const $ = (id) => document.getElementById(id);
const text = (tag, value, className = "") => { const el = document.createElement(tag); el.textContent = value; el.className = className; return el; };
export function enhance(application) {
  installSymbols();
  let components, fleetSource, importedSource, days = 30, generation = 0, lastFleet, countries;
  let recognition, commandGeneration = 0;
  const panel = document.createElement("details");
  panel.id = "basyrix-console";
  panel.innerHTML = `<summary>BASYRIX CONSOLE</summary><div class="bx-console-body">
    <nav aria-label="Basyrix navigation"><a href="https://spyshield.basyrix.com/">Shield</a><a href="https://secops.basyrix.com/">SecOps</a><a href="https://spyshield.basyrix.com/settings">Settings</a></nav>
    <section><h2>Command globe</h2><form id="bx-command"><label for="bx-query">Type a command or use your microphone</label><div class="bx-command-row"><input id="bx-query" placeholder="Show flights, fly to London, FLIR" autocomplete="off"><button type="submit">Run</button><button id="bx-speak" type="button" aria-label="Speak a globe command">Speak</button></div></form><p id="bx-command-result" role="status">Commands are available when the globe is ready.</p></section>
    <section><div class="bx-heading"><h2>Fleet detections</h2><select id="bx-days" aria-label="Fleet time window"><option value="1">24 hours</option><option value="7">7 days</option><option value="30" selected>30 days</option><option value="90">90 days</option></select></div><p id="bx-fleet-status" role="status">Connecting to Shield...</p><div id="bx-fleet-totals"></div><label class="bx-check"><input id="bx-fleet-visible" type="checkbox" checked> Show country aggregates</label><p class="bx-note">Country centres represent aggregated scan results, not device locations.</p><div id="bx-fleet-countries"></div><button id="bx-refresh" type="button">Refresh fleet</button></section>
    <section><h2>Your data</h2><label for="bx-import">Import GeoJSON points, routes or building footprints</label><input id="bx-import" type="file" accept=".geojson,.json,application/geo+json,application/json"><p id="bx-import-status" role="status">Files stay in this browser session. Building height properties become 3D extrusions.</p><button id="bx-clear-import" type="button">Clear imported data</button></section>
    <section><h2>Connections</h2><div id="bx-connections"></div><p class="bx-note">Feed coverage and freshness appear in each layer's panel. Missing keys never produce simulated live data.</p></section>
    <footer>Built with <a href="https://github.com/bilawalsidhu/gods-eye-view" target="_blank" rel="noopener">God's Eye View</a> by Bilawal Sidhu. Globe imagery: NASA Blue Marble; Google attribution remains visible when active.</footer>
  </div>`;
  document.body.append(panel);
  const brand = document.querySelector("#title-bar .subtitle");
  if (brand) brand.textContent = "BASYRIX | GLOBAL CONTEXT + FLEET INTELLIGENCE";
  for (const connection of window.BASYRIX_CONFIG?.connections || []) {
    const row = text("div", "", "bx-connection");
    row.append(text("span", connection.name), text("strong", connection.ready ? "KEY CONFIGURED" : "NOT CONFIGURED", connection.ready ? "bx-connected" : ""));
    $("bx-connections").append(row);
  }
  if (!window.BASYRIX_CONFIG?.connections?.find((row) => row.id === "voice")?.ready) document.body.classList.add("basyrix-browser-voice");
  const say = (value) => { $("bx-command-result").textContent = value; };
  async function execute(value) {
    if (!components) return say("The globe is still starting. Try again shortly.");
    const command = parseCommand(value);
    if (!command) return say("Try: show flights, hide cameras, fly to London, reset globe, NVG or FLIR.");
    const ticket = ++commandGeneration;
    say("Applying command...");
    try {
      const pending = components.tools.voiceCommands.runner(command.name, command.args);
      // The keyless Earth texture needs no animated world transition.
      if (command.name === "zoom_to_globe" && !window.BASYRIX_CONFIG?.googleApiKey && !window.BASYRIX_CONFIG?.cesiumToken) components.scene.viewer.camera.completeFlight();
      let result = await pending;
      // Cesium may cancel a no-op flight when the camera is already at its target.
      if (command.name === "zoom_to_globe" && result?.cancelled && Math.abs(components.scene.viewer.camera.positionCartographic.height - 18000000) < 1000) result = { ...result, ok: true };
      if (ticket === commandGeneration) say(result?.ok === false ? result.error || (result.cancelled ? "Command cancelled by another camera action. Try again." : "This command is unavailable.") : `Applied: ${value}`);
    } catch { if (ticket === commandGeneration) say("The command could not be applied. Check the selected layer's source status."); }
  }
  $("bx-command").addEventListener("submit", (event) => { event.preventDefault(); void execute($("bx-query").value); });
  const Speech = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!Speech) { $("bx-speak").disabled = true; $("bx-speak").title = "This browser does not support speech recognition. Type a command instead."; }
  else $("bx-speak").addEventListener("click", () => {
    if (recognition) { recognition.abort(); return; }
    recognition = new Speech(); recognition.lang = navigator.language || "en-US"; recognition.interimResults = false;
    recognition.onresult = (event) => { const value = event.results[0][0].transcript; $("bx-query").value = value; void execute(value); };
    recognition.onerror = (event) => say(`Microphone: ${event.error}. You can type the command instead.`);
    recognition.onend = () => { recognition = null; $("bx-speak").textContent = "Speak"; };
    try { recognition.start(); $("bx-speak").textContent = "Stop"; say("Listening. Your browser may use its speech recognition service."); }
    catch { recognition = null; say("Microphone unavailable. Type a command instead."); }
  });
  async function drawFleet() {
    if (!components || !lastFleet || !countries) return;
    const viewer = components.scene.viewer;
    if (fleetSource) viewer.dataSources.remove(fleetSource, true);
    fleetSource = new Cesium.CustomDataSource("Basyrix fleet aggregates");
    const byIso = new Map(countries.features.map((feature) => [feature.properties.iso, feature.properties]));
    for (const row of lastFleet.countries || []) {
      const geo = byIso.get(row.country); if (!geo || !Number.isFinite(geo.lx) || !Number.isFinite(geo.ly)) continue;
      const detections = (row.compromised || 0) + (row.suspicious || 0);
      if (!detections) continue;
      fleetSource.entities.add({ name: `${geo.name}: ${detections} detections`, position: Cesium.Cartesian3.fromDegrees(geo.lx, geo.ly),
        point: { pixelSize: Math.min(22, 8 + Math.sqrt(detections) * 2), color: Cesium.Color.fromCssColorString(row.compromised ? "#EF4444" : "#F59E0B"), outlineColor: Cesium.Color.WHITE, outlineWidth: 1, disableDepthTestDistance: Infinity },
        label: { text: `${geo.name} · ${detections}`, font: "12px sans-serif", fillColor: Cesium.Color.WHITE, pixelOffset: new Cesium.Cartesian2(0, -20), showBackground: true, distanceDisplayCondition: new Cesium.DistanceDisplayCondition(0, 12e6) },
      });
    }
    fleetSource.show = $("bx-fleet-visible").checked;
    await viewer.dataSources.add(fleetSource); viewer.scene.requestRender();
  }
  async function refreshFleet() {
    const ticket = ++generation;
    $("bx-fleet-status").textContent = lastFleet ? "Refreshing; previous snapshot remains visible." : "Connecting to Shield...";
    try {
      const response = await fetch(`/basyrix/fleet?days=${days}`, { cache: "no-store", signal: AbortSignal.timeout(15000) });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (ticket !== generation) return;
      lastFleet = data;
      $("bx-fleet-status").textContent = `Fleet snapshot · ${new Date().toLocaleTimeString()}`;
      $("bx-fleet-totals").replaceChildren();
      for (const [label, key] of [["Scans", "scans"], ["Compromised", "compromised"], ["Suspicious", "suspicious"]]) {
        const item = text("div", "", "bx-stat"); item.append(text("strong", Number(data.totals?.[key] || 0).toLocaleString()), text("span", label)); $("bx-fleet-totals").append(item);
      }
      $("bx-fleet-countries").replaceChildren();
      for (const row of [...(data.countries || [])].sort((a, b) => (b.compromised || 0) - (a.compromised || 0)).slice(0, 8)) {
        const geo = countries?.features.find((f) => f.properties.iso === row.country)?.properties;
        const button = text("button", `${geo?.name || row.country} · ${Number(row.scans || 0).toLocaleString()} scans`);
        button.type = "button";
        button.addEventListener("click", () => { if (components && geo) components.scene.viewer.camera.flyTo({ destination: Cesium.Cartesian3.fromDegrees(geo.lx, geo.ly, 2e6), duration: matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 1.2 }); });
        $("bx-fleet-countries").append(button);
      }
      if (!(data.countries || []).length) $("bx-fleet-countries").append(text("p", "No scans in this time window."));
      await drawFleet();
    } catch {
      if (ticket === generation) $("bx-fleet-status").textContent = lastFleet ? "Fleet source unavailable. Displaying the previous snapshot." : "Fleet source unavailable. Other globe layers remain available.";
    }
  }
  $("bx-days").addEventListener("change", () => { days = Number($("bx-days").value); void refreshFleet(); });
  $("bx-refresh").addEventListener("click", () => void refreshFleet());
  $("bx-fleet-visible").addEventListener("change", () => { if (fleetSource) { fleetSource.show = $("bx-fleet-visible").checked; components.scene.viewer.scene.requestRender(); } });
  $("bx-import").addEventListener("change", async (event) => {
    const file = event.target.files[0]; if (!file) return;
    if (!components) { $("bx-import-status").textContent = "Wait for the globe to finish starting."; return; }
    if (file.size > 5e6) { $("bx-import-status").textContent = "Choose a GeoJSON file smaller than 5 MB."; return; }
    const viewer = components.scene.viewer;
    try {
      const geojson = JSON.parse(await file.text());
      if (!geojson || !["FeatureCollection", "Feature"].includes(geojson.type)) throw new Error("invalid GeoJSON");
      // GeoJSON descriptions from uploads are never trusted HTML.
      const features = geojson.type === "FeatureCollection" ? geojson.features : [geojson];
      if (!Array.isArray(features) || features.length > 10000) throw new Error("too many features");
      const safe = { type: "FeatureCollection", features: features.map((feature) => ({ type: "Feature", geometry: feature.geometry, properties: { name: String(feature.properties?.name || "Imported feature").slice(0, 160), height: Math.min(10000, Math.max(0, Number(feature.properties?.height) || Number(feature.properties?.["building:levels"]) * 3 || 0)) } })) };
      const source = await Cesium.GeoJsonDataSource.load(safe, { stroke: Cesium.Color.fromCssColorString("#37C3EC"), fill: Cesium.Color.fromCssColorString("#37C3EC").withAlpha(.35), clampToGround: false });
      for (const entity of source.entities.values) { entity.description = undefined; if (entity.polygon) { entity.polygon.height = 0; entity.polygon.extrudedHeight = entity.properties?.height?.getValue() || 0; } }
      if (importedSource) viewer.dataSources.remove(importedSource, true);
      importedSource = await viewer.dataSources.add(source);
      void viewer.flyTo(source, { duration: 1 }).catch(() => {});
      $("bx-import-status").textContent = `${source.entities.values.length} features imported from ${file.name}.`;
    } catch { $("bx-import-status").textContent = "This file could not be loaded. Use GeoJSON with at most 10,000 valid features."; }
  });
  $("bx-clear-import").addEventListener("click", () => { if (importedSource && components) components.scene.viewer.dataSources.remove(importedSource, true); importedSource = null; $("bx-import").value = ""; $("bx-import-status").textContent = "Imported data cleared."; });
  fetch("/countries.geojson").then((response) => { if (!response.ok) throw new Error(); return response.json(); }).then((data) => { countries = data; if (lastFleet) void refreshFleet(); else void drawFleet(); }).catch(() => {});
  void refreshFleet();
  const interval = setInterval(() => { if (!document.hidden) void refreshFleet(); }, 60000);
  window.addEventListener("pagehide", () => { clearInterval(interval); recognition?.abort(); }, { once: true });
  application.start().then(async (ready) => { await ready.controls.styleManager.initialRestorePromise?.catch(() => {}); components = ready; const plainStart = [...new URLSearchParams(location.search).keys()].every((key) => key === "welcome") && !location.hash; if (plainStart && !window.BASYRIX_CONFIG?.googleApiKey && !window.BASYRIX_CONFIG?.cesiumToken) { const reset = ready.tools.voiceCommands.runner("zoom_to_globe", {}); ready.scene.viewer.camera.completeFlight(); await reset; } say("Ready. Try: show flights, fly to London, reset globe, NVG or FLIR."); void drawFleet(); }).catch(() => { say("3D rendering is unavailable on this device. Fleet data remains available here."); panel.open = true; });
}
