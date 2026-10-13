// Compatibility surface used by Next lint root discovery and Vinext dynamic imports.
// Matching is implemented by tinyglobby/picomatch, without braces or micromatch.
import * as tiny from "tinyglobby";
import { isAbsolute } from "node:path";
const supported = new Set(["cwd", "onlyDirectories", "onlyFiles", "absolute", "dot", "ignore", "followSymbolicLinks", "caseSensitiveMatch", "braceExpansion", "extglob", "globstar", "deep", "fs", "signal"]);
function options(patterns, input = {}) {
  for (const key of Object.keys(input)) {
    if (!supported.has(key)) throw new TypeError(`Unsupported fast-glob option: ${key}`);
  }
  const positive = (typeof patterns === "string" ? [patterns] : patterns).filter(pattern => !pattern.startsWith("!"));
  const absolute = positive.some(isAbsolute);
  if (absolute && positive.some(pattern => !isAbsolute(pattern))) throw new TypeError("Mixed absolute and relative glob patterns are unsupported");
  return { ...input, absolute: absolute || input.absolute, expandDirectories: false };
}
function validate(patterns) {
  for (const pattern of typeof patterns === "string" ? [patterns] : patterns) {
    if (typeof pattern !== "string") throw new TypeError("Glob patterns must be strings");
    if (pattern.length > 4096) throw new RangeError("Glob pattern exceeds 4096 characters");
    let depth = 0;
    for (let i = 0; i < pattern.length; i++) {
      if (pattern[i] === "\\") { i++; continue; }
      if (pattern[i] === "{" && ++depth > 32) throw new RangeError("Glob brace nesting exceeds 32 levels");
      if (pattern[i] === "}") depth = Math.max(0, depth - 1);
    }
  }
  return patterns;
}
const paths = entries => entries.map(path => path.replace(/\/$/, ""));
async function glob(patterns, input) { return paths(await tiny.glob(validate(patterns), options(patterns, input))); }
function globSync(patterns, input) { return paths(tiny.globSync(validate(patterns), options(patterns, input))); }
export { glob, globSync };
export const sync = globSync;
export default Object.assign(glob, { glob, globSync, sync });
