// Stage the same first-party, public country asset used by Android, without
// keeping a second binary in git. This does not access any device position.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const input = new URL("../../mobile/spyshield-android/app/src/main/assets/maps/mauritius/", import.meta.url);
const output = new URL("../../app/spyshield-web/location-roads.generated.js", import.meta.url);
const [json, bytes] = await Promise.all([
  readFile(new URL("metadata.json", input), "utf8"),
  readFile(new URL("roads.brm.gz", input)),
]);
const meta = JSON.parse(json);
if (meta.format !== "BRM1" || meta.asset !== "roads.brm.gz" ||
    !Number.isInteger(meta.line_count) || meta.line_count < 1 || meta.line_count > 100000 ||
    bytes.length !== meta.compressed_bytes || bytes.length > 2000000 ||
    createHash("sha256").update(bytes).digest("hex") !== meta.compressed_sha256) {
  throw new Error("Canonical Mauritius road pack failed size, format, or digest validation");
}
await writeFile(output, "/* Generated from the canonical public ODbL Mauritius road pack. */\nexport default " +
  JSON.stringify({ lines: meta.line_count, bytes: bytes.toString("base64") }) + ";\n");
