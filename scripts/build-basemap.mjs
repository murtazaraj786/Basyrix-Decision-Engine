#!/usr/bin/env node
/**
 * Builds the self-hosted world basemap every Basyrix map uses (SecOps threat map, God's Eye):
 *
 *   app/basemap/tiles/{z}/{x}/{y}.mvt   vector tiles, zoom 0-5 (maps over-zoom them beyond that)
 *   app/basemap/fonts/<stack>/<range>.pbf  label glyphs, Latin and Cyrillic ranges only
 *   app/basemap/style.json              MapLibre style in Basyrix tokens
 *
 * Source: a Protomaps daily build (OpenStreetMap data, ODbL). Same-origin static files, so the
 * pages' CSP needs no third-party tile host and there is no API key or rate limit to hit.
 *
 * Usage (needs `cd app && npm ci` for pmtiles and @protomaps/basemaps, plus the pmtiles CLI from
 * https://github.com/protomaps/go-pmtiles/releases):
 *
 *   pmtiles extract https://build.protomaps.com/<YYYYMMDD>.pmtiles world.pmtiles --maxzoom=5
 *   node scripts/build-basemap.mjs world.pmtiles
 */
import { createRequire } from "node:module";
import { mkdirSync, openSync, readSync, rmSync, writeFileSync, fstatSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(join(root, "app", "package.json"));
const { PMTiles } = require("pmtiles");
const basemaps = require("@protomaps/basemaps");

const OUT = join(root, "app", "basemap");
const MAX_ZOOM = 5;
const FONTS = ["Noto Sans Regular", "Noto Sans Medium", "Noto Sans Italic"];
// Basic Latin through Cyrillic, plus general punctuation. Labels are requested in English, so
// other scripts are rare at these zooms; a missing range only drops that one label.
const RANGES = ["0-255", "256-511", "512-767", "768-1023", "1024-1279", "8192-8447"];
const GLYPHS = "https://raw.githubusercontent.com/protomaps/basemaps-assets/main/fonts";

// Basyrix tokens (design/tokens.css). Water is the page background so land reads as the surface.
const T = { bg: "#0A0C10", surface: "#0F1117", surface2: "#161B26", surface3: "#1E2433", border: "#1E2D40", muted: "#8391A7", dim: "#94A3B8" };

function flavor() {
  const f = structuredClone(basemaps.namedFlavor("dark"));
  for (const k of Object.keys(f)) if (typeof f[k] === "string") f[k] = T.surface2;
  Object.assign(f, {
    background: T.bg,
    water: T.bg,
    earth: T.surface2,
    glacier: T.surface3,
    boundaries: "#2C4260",
    buildings: T.surface3,
    ocean_label: "#4A5568",
    country_label: T.muted,
    state_label: "#4A5568",
    state_label_halo: T.bg,
    city_label: T.dim,
    city_label_halo: T.bg,
    subplace_label: T.muted,
    subplace_label_halo: T.bg,
    roads_label_minor: T.muted,
    roads_label_minor_halo: T.bg,
    roads_label_major: T.muted,
    roads_label_major_halo: T.bg,
    address_label: T.muted,
    address_label_halo: T.bg,
    highway: T.surface3,
    major: T.surface3,
  });
  for (const k of Object.keys(f.landcover)) f.landcover[k] = T.surface2;
  return f;
}

function style() {
  const layers = basemaps
    .layers("protomaps", flavor(), { lang: "en" })
    // No sprite is shipped, so drop the layers that only draw icons and strip icons from the rest.
    .filter((l) => !["pois", "roads_shields", "roads_oneway"].includes(l.id))
    .map((l) => {
      if (!l.layout) return l;
      const layout = Object.fromEntries(Object.entries(l.layout).filter(([k]) => !k.startsWith("icon-")));
      return { ...l, layout };
    });
  return {
    version: 8,
    name: "Basyrix",
    // Paths are same-origin; pages prefix location.origin before handing this to MapLibre.
    glyphs: "/basemap/fonts/{fontstack}/{range}.pbf",
    sources: {
      protomaps: {
        type: "vector",
        tiles: ["/basemap/tiles/{z}/{x}/{y}.mvt"],
        minzoom: 0,
        maxzoom: MAX_ZOOM,
        attribution: "© OpenStreetMap contributors, Protomaps",
      },
    },
    layers,
  };
}

class FileSource {
  constructor(path) {
    this.fd = openSync(path, "r");
    this.size = fstatSync(this.fd).size;
    this.path = path;
  }
  getKey() {
    return this.path;
  }
  async getBytes(offset, length) {
    const buf = Buffer.alloc(Math.min(length, this.size - offset));
    readSync(this.fd, buf, 0, buf.length, offset);
    return { data: buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length) };
  }
}

async function tiles(pmtilesPath) {
  const pm = new PMTiles(new FileSource(pmtilesPath));
  const header = await pm.getHeader();
  if (header.maxZoom < MAX_ZOOM) throw new Error(`archive stops at z${header.maxZoom}; extract with --maxzoom=${MAX_ZOOM}`);
  const dir = join(OUT, "tiles");
  rmSync(dir, { recursive: true, force: true });
  let written = 0, bytes = 0;
  for (let z = 0; z <= MAX_ZOOM; z++) {
    const n = 2 ** z;
    for (let x = 0; x < n; x++) {
      for (let y = 0; y < n; y++) {
        const t = await pm.getZxy(z, x, y);
        if (!t) continue;
        let data = Buffer.from(t.data);
        // getZxy already decompresses when it can; gunzip anything still gzipped.
        if (data[0] === 0x1f && data[1] === 0x8b) data = gunzipSync(data);
        mkdirSync(join(dir, String(z), String(x)), { recursive: true });
        writeFileSync(join(dir, String(z), String(x), `${y}.mvt`), data);
        written++;
        bytes += data.length;
      }
    }
  }
  console.log(`tiles: ${written} files, ${(bytes / 1e6).toFixed(1)} MB`);
}

async function glyphs() {
  for (const font of FONTS) {
    const dir = join(OUT, "fonts", font);
    mkdirSync(dir, { recursive: true });
    for (const range of RANGES) {
      const res = await fetch(`${GLYPHS}/${encodeURIComponent(font)}/${range}.pbf`);
      if (!res.ok) throw new Error(`glyphs ${font} ${range}: HTTP ${res.status}`);
      writeFileSync(join(dir, `${range}.pbf`), Buffer.from(await res.arrayBuffer()));
    }
  }
  console.log(`glyphs: ${FONTS.length} fonts x ${RANGES.length} ranges`);
}

const input = process.argv[2];
if (!input) {
  console.error("usage: node scripts/build-basemap.mjs <world.pmtiles>");
  process.exit(1);
}
mkdirSync(OUT, { recursive: true });
await tiles(resolve(input));
await glyphs();
writeFileSync(join(OUT, "style.json"), JSON.stringify(style()));
console.log("style: app/basemap/style.json");
