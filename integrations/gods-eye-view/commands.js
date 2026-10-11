const styles = { normal: "normal", crt: "retro", nvg: "surveillance", "night vision": "surveillance", flir: "thermal", thermal: "thermal", noir: "noir", snow: "snow", anime: "anime" };
const layers = { flights: "flights", aircraft: "flights", military: "military", satellites: "satellites", earthquakes: "earthquakes", cameras: "cctv", ships: "ais-live-vessels", vessels: "ais-live-vessels", traffic: "traffic", weather: "weather-radar", radar: "weather-radar", lightning: "weather-lightning", wind: "wind", cyclones: "weather-cyclones", bikeshare: "bikeshare", installations: "military-installations", alpr: "alpr-cameras", imagery: "recent-imagery", "fire perimeters": "fire-perimeters", fires: "local-firms", launches: "rocket-launches", radio: "radio", transit: "transit", cables: "telegeography-submarine-cables" };
export function parseCommand(input) {
  const text = String(input).trim().replace(/\s+/g, " ");
  const lower = text.toLowerCase();
  if (/^(reset|reset globe|globe|home)$/.test(lower)) return { name: "zoom_to_globe", args: {} };
  if (styles[lower]) return { name: "set_visual_style", args: { style: styles[lower] } };
  const toggle = lower.match(/^(show|hide|enable|disable) (.+)$/);
  if (toggle && layers[toggle[2]]) return { name: "set_layer_visibility", args: { layerId: layers[toggle[2]], enabled: ["show", "enable"].includes(toggle[1]) } };
  const go = text.match(/^(?:fly to|go to|find) (.+)$/i);
  if (go) return { name: "fly_to_location", args: { query: go[1] } };
  return null;
}
