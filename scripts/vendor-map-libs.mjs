#!/usr/bin/env node
/**
 * Vendors the map and globe libraries, so no Basyrix page loads code from a third-party CDN.
 *
 *   node scripts/vendor-map-libs.mjs           download the pinned npm packages and write the files
 *   node scripts/vendor-map-libs.mjs --check   verify the committed files (offline)
 *
 * Files are byte-for-byte what npm publishes. The version is in the path, so app/_headers can let
 * browsers keep them for a year: to upgrade, change the version and hashes here and the page's URL.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** [package, version, output directories, { file in the package: sha256 }] */
const LIBS = [
  ["maplibre-gl", "4.7.1", ["app/vendor"], {
    "dist/maplibre-gl.js": "be9633c4d870e26fb37f1cfe5c5a77181667114003ea16207ac7850d8da8add1",
    "dist/maplibre-gl.css": "576b085fdd9487a65a19215328c1e086c07ce5bf6da09b666b3806d3d008dae9",
    "LICENSE.txt": "ee5fc05a0677eaf69601d2c7db0d9ecd6cc27c3abc1d0733bc9ed34707cf8ef2",
  }],
  ["maplibre-gl", "5.6.0", ["app/vendor", "marketing/public/vendor"], {
    "dist/maplibre-gl.js": "07e6ca71a5b6d835a7c3803fb484f0a6e5f0dcbfa131407666edb9e9316564f9",
    "dist/maplibre-gl.css": "792ac997dcf6ae6f643eb4e2dee4630c85e7056526bd8fb85ffe83c67d6c41b4",
    "LICENSE.txt": "ee5fc05a0677eaf69601d2c7db0d9ecd6cc27c3abc1d0733bc9ed34707cf8ef2",
  }],
  ["globe.gl", "2.39.3", ["app/vendor"], {
    "dist/globe.gl.min.js": "89bd5748d4be136985b30bd2549b96efb7897ef34956c04f19a9115225b197a7",
    "LICENSE": "c633a0da18abe4208665d9faf574f38084bbe38ce5bf743e9ecc06e50b941b59",
  }],
  ["three-globe", "2.45.7", ["app/vendor"], {
    "example/img/earth-dark.jpg": "8b8f3a4e258428b6e669a0799fb8b6f2db15c6240825d6a7c75963829b576994",
    "example/img/earth-topology.png": "839b12da2e4dd346b256cebae72e10c479a102c8980a22084c41275e4b9a0e12",
    "LICENSE": "c633a0da18abe4208665d9faf574f38084bbe38ce5bf743e9ecc06e50b941b59",
  }],
];

let failed = false;
for (const [name, version, targets, files] of LIBS) {
  const paths = (file) => targets.map((dir) => join(root, dir, `${name}-${version}`, file.split("/").pop()));
  if (process.argv.includes("--check")) {
    for (const [file, expected] of Object.entries(files)) {
      for (const path of paths(file)) {
        let actual = "missing";
        try { actual = sha(readFileSync(path)); } catch { /* reported below */ }
        if (actual !== expected) { failed = true; console.error(`${path}: expected ${expected}, got ${actual}`); }
      }
    }
    continue;
  }
  const tmp = mkdtempSync(join(tmpdir(), "vendor-"));
  try {
    execFileSync("npm", ["pack", `${name}@${version}`, "--silent", "--pack-destination", tmp]);
    execFileSync("tar", ["-xzf", join(tmp, `${name}-${version}.tgz`), "-C", tmp]);
    for (const [file, expected] of Object.entries(files)) {
      const bytes = readFileSync(join(tmp, "package", file));
      if (sha(bytes) !== expected) throw new Error(`${name}@${version} ${file} does not match its pinned hash`);
      for (const path of paths(file)) { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, bytes); }
    }
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}
if (failed) process.exit(1);
console.log(process.argv.includes("--check") ? "Vendored map libraries match their pinned hashes." : "Vendored map libraries written.");
