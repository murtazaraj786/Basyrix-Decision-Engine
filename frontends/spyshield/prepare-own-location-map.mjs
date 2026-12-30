// Stage the same first-party, public country asset used by Android, without
// keeping a second binary in git. This does not access any device position.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const input = new URL("../../mobile/spyshield-android/app/src/main/assets/maps/", import.meta.url);
const output = new URL("../../app/spyshield-web/location-roads.generated.js", import.meta.url);
const catalogue = {};
for (const id of ["mauritius", "uk", "world"]) {
  const dir = new URL(id + "/", input);
  const [json, bytes] = await Promise.all([
    readFile(new URL("metadata.json", dir), "utf8"),
    readFile(new URL("roads.brm.gz", dir)),
  ]);
  const meta = JSON.parse(json);
  if (meta.format !== "BRM1" || meta.asset !== "roads.brm.gz" ||
      !Number.isInteger(meta.line_count) || meta.line_count < 1 || meta.line_count > 100000 ||
      bytes.length !== meta.compressed_bytes || bytes.length > 2000000 ||
      createHash("sha256").update(bytes).digest("hex") !== meta.compressed_sha256) {
    throw new Error("Canonical road pack failed size, format, or digest validation: " + id);
  }
  catalogue[id] = { lines: meta.line_count, bytes: bytes.toString("base64") };
}
await writeFile(output, "/* Generated from canonical public map packs: ODbL and public domain. */\nexport default " +
  JSON.stringify(catalogue) + ";\n");
