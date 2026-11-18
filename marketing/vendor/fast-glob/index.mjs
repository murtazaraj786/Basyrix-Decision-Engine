// Compatibility surface used by Next lint root discovery and Vinext imports.
// Owned filesystem traversal and bounded matching: no tinyglobby/fdir dependency.
import * as nativeFs from 'node:fs';
import { isAbsolute, resolve, relative, dirname, sep } from 'node:path';
import match from '../../../integrations/gods-eye-view/vendor/path-patterns/index.cjs';

const supported = new Set(['cwd', 'onlyDirectories', 'onlyFiles', 'absolute', 'dot', 'ignore', 'followSymbolicLinks', 'caseSensitiveMatch', 'braceExpansion', 'extglob', 'globstar', 'deep', 'fs', 'signal']);
const posix = value => value.split(sep).join('/');
function setup(patterns, input = {}) {
  for (const key of Object.keys(input)) if (!supported.has(key)) throw new TypeError(`Unsupported fast-glob option: ${key}`);
  const list = typeof patterns === 'string' ? [patterns] : patterns;
  if (!Array.isArray(list)) throw new TypeError('Glob patterns must be strings or an array');
  if (list.length > 256) throw new RangeError('Too many glob patterns');
  const excluded = [], positive = [];
  for (const pattern of list) {
    if (typeof pattern !== 'string') throw new TypeError('Glob patterns must be strings');
    (pattern.startsWith('!') && !pattern.startsWith('!(') ? excluded : positive).push(pattern.startsWith('!') && !pattern.startsWith('!(') ? pattern.slice(1) : pattern);
  }
  const absolute = positive.some(isAbsolute);
  if (absolute && positive.some(pattern => !isAbsolute(pattern))) throw new TypeError('Mixed absolute and relative glob patterns are unsupported');
  const options = { dot: !!input.dot, nocase: input.caseSensitiveMatch === false, nobrace: input.braceExpansion === false, noext: input.extglob === false, noglobstar: input.globstar === false };
  const accept = match(positive, options), ignore = match([...excluded, ...(typeof input.ignore === 'string' ? [input.ignore] : input.ignore ?? [])], options);
  const cwd = resolve(input.cwd ?? '.'), roots = positive.map(pattern => {
    const info = match.scan(pattern, options);
    return resolve(cwd, info.isGlob ? info.base || '.' : dirname(pattern));
  });
  const deep = input.deep ?? Infinity;
  if (deep !== Infinity && (!Number.isInteger(deep) || deep < 0)) throw new TypeError('Glob deep must be a nonnegative integer');
  return { input, cwd, roots: [...new Set(roots)], accept, ignore, absolute, deep, fs: { ...nativeFs, ...input.fs } };
}
function globSync(patterns, input = {}) {
  const context = setup(patterns, input), results = new Set(), visited = new Set(); let count = 0;
  function walk(directory, depth, ancestors) {
    context.input.signal?.throwIfAborted();
    if (++count > 100000) throw new RangeError('Glob traversal exceeds 100000 entries');
    let real;
    try { real = context.fs.realpathSync(directory); } catch (error) { if (['ENOENT', 'ENOTDIR'].includes(error.code)) return; throw error; }
    if (ancestors.has(real)) return;
    const nextAncestors = new Set([...ancestors, real]);
    let entries;
    try { entries = context.fs.readdirSync(directory, { withFileTypes: true }); } catch (error) { if (['ENOENT', 'ENOTDIR'].includes(error.code)) return; throw error; }
    for (const entry of entries) {
      context.input.signal?.throwIfAborted();
      if (++count > 100000) throw new RangeError('Glob traversal exceeds 100000 entries');
      const full = resolve(directory, entry.name), key = posix(full);
      if (visited.has(key)) continue;
      visited.add(key);
      let directoryEntry = entry.isDirectory(), fileEntry = entry.isFile();
      if (entry.isSymbolicLink()) {
        if (context.input.followSymbolicLinks === false) continue;
        try { const stat = context.fs.statSync(full); directoryEntry = stat.isDirectory(); fileEntry = stat.isFile(); } catch (error) { if (['ENOENT', 'ELOOP'].includes(error.code)) continue; throw error; }
      }
      const candidate = context.absolute ? key : posix(relative(context.cwd, full));
      const wantedType = context.input.onlyDirectories ? directoryEntry : context.input.onlyFiles === false ? fileEntry || directoryEntry : fileEntry;
      if (wantedType && context.accept(candidate) && !context.ignore(candidate)) results.add(context.absolute || context.input.absolute ? key : candidate);
      if (directoryEntry && depth < context.deep) walk(full, depth + 1, nextAncestors);
    }
  }
  for (const root of context.roots) walk(root, 0, new Set());
  return [...results].sort();
}
async function glob(patterns, input) { return globSync(patterns, input); }
export { glob, globSync };
export const sync = globSync;
export default Object.assign(glob, { glob, globSync, sync });
