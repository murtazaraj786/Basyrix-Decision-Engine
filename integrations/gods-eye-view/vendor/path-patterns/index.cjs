'use strict';

// Owned implementation, not a fork or vendored copy of a registry matcher.
// Match reachable string positions instead of compiling nested regular expressions.
const LIMIT = 4096, MAX_ALTERNATIVES = 256, MAX_DEPTH = 32, MAX_STEPS = 1_000_000;
let sequenceId = 0;
function bounded(value, label) {
  if (typeof value !== 'string') throw new TypeError(`${label} must be a string`);
  if (value.length > LIMIT) throw new RangeError(`${label} exceeds 4096 characters`);
  return value;
}
function tick(context) {
  if (--context.budget.remaining < 0) throw new RangeError('Path matching operation budget exceeded');
}
function expand(pattern, enabled = true, depth = 0) {
  if (!enabled) return [pattern];
  if (depth > MAX_DEPTH) throw new RangeError('Glob brace nesting exceeds 32 levels');
  let start = -1, level = 0;
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === '\\') { i++; continue; }
    if (pattern[i] === '{') { if (start < 0) start = i; if (++level > MAX_DEPTH) throw new RangeError('Glob brace nesting exceeds 32 levels'); }
    if (pattern[i] !== '}' || start < 0 || --level !== 0) continue;
    const body = pattern.slice(start + 1, i), parts = []; let begin = 0, nested = 0;
    for (let j = 0; j < body.length; j++) {
      if (body[j] === '\\') { j++; continue; }
      if (body[j] === '{') nested++;
      if (body[j] === '}') nested--;
      if (body[j] === ',' && nested === 0) { parts.push(body.slice(begin, j)); begin = j + 1; }
    }
    parts.push(body.slice(begin));
    if (parts.length === 1) {
      const range = body.match(/^(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?$/);
      if (range) {
        const from = Number(range[1]), to = Number(range[2]), step = Math.abs(Number(range[3] ?? 1));
        if (!step || !Number.isSafeInteger(from) || !Number.isSafeInteger(to) || Math.abs(to - from) / step >= MAX_ALTERNATIVES) throw new RangeError('Glob brace expansion exceeds 256 alternatives');
        const width = /^-?0\d/.test(range[1]) || /^-?0\d/.test(range[2]) ? Math.max(range[1].replace('-', '').length, range[2].replace('-', '').length) : 0;
        parts.length = 0;
        for (let n = from; from <= to ? n <= to : n >= to; n += from <= to ? step : -step) parts.push((n < 0 ? '-' : '') + String(Math.abs(n)).padStart(width, '0'));
      } else {
        // A single literal brace body is not expansion syntax; scan the suffix.
        return expand(pattern.slice(i + 1), true, depth + 1).map(tail => pattern.slice(0, i + 1) + tail);
      }
    }
    const result = [];
    for (const part of parts) {
      result.push(...expand(pattern.slice(0, start) + part + pattern.slice(i + 1), true, depth + 1));
      if (result.length > MAX_ALTERNATIVES) throw new RangeError('Glob brace expansion exceeds 256 alternatives');
    }
    return result;
  }
  return [pattern];
}
function parseSegment(source, options, depth = 0) {
  if (depth > MAX_DEPTH) throw new RangeError('Glob extglob nesting exceeds 32 levels');
  const tokens = [];
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '\\' && i + 1 < source.length) { tokens.push({ kind: 'literal', value: source[++i] }); continue; }
    if (!options.noext && '@?+*!'.includes(c) && source[i + 1] === '(') {
      let level = 1, end = i + 2, begin = end; const parts = [];
      for (; end < source.length; end++) {
        if (source[end] === '\\') { end++; continue; }
        if (source[end] === '(' && ++level > MAX_DEPTH) throw new RangeError('Glob extglob nesting exceeds 32 levels');
        if (source[end] === ')' && --level === 0) { parts.push(source.slice(begin, end)); break; }
        if (source[end] === '|' && level === 1) { parts.push(source.slice(begin, end)); begin = end + 1; }
      }
      if (level !== 0) throw new SyntaxError('Unclosed glob extglob');
      if (parts.length > MAX_ALTERNATIVES) throw new RangeError('Too many extglob alternatives');
      tokens.push({ kind: 'group', operator: c, branches: parts.map(part => parseSegment(part, options, depth + 1)) }); i = end; continue;
    }
    if (c === '*') { if (tokens.at(-1)?.kind !== 'star') tokens.push({ kind: 'star' }); continue; }
    if (c === '?') { tokens.push({ kind: 'one' }); continue; }
    if (c === '[') {
      let end = i + 1; if ('!^'.includes(source[end])) end++;
      if (source[end] === ']') end++;
      while (end < source.length && source[end] !== ']') { if (source[end] === '\\') end++; end++; }
      if (end < source.length) {
        let body = source.slice(i + 1, end); if (body.startsWith('!')) body = '^' + body.slice(1);
        // One character only: no quantifier, repetition or recursive regex source.
        tokens.push({ kind: 'class', value: new RegExp(`^[${body}]$`, options.nocase ? 'i' : '') }); i = end; continue;
      }
      if (options.strictBrackets) throw new SyntaxError('Unclosed glob character class');
    }
    tokens.push({ kind: 'literal', value: c });
  }
  if (tokens.length > 512) throw new RangeError('Glob segment exceeds 512 tokens');
  return { id: ++sequenceId, tokens };
}
function reachable(sequence, index, start, input, context) {
  tick(context);
  const key = `${sequence.id}:${index}:${start}`;
  if (context.memo.has(key)) return context.memo.get(key);
  if (index === sequence.tokens.length) return new Set([start]);
  const token = sequence.tokens[index]; let next = new Set();
  if (token.kind === 'literal') {
    if (input[start] === token.value) next.add(start + 1);
  } else if (token.kind === 'one' || token.kind === 'class') {
    if (start < input.length && (token.kind === 'one' || token.value.test(input[start]))) next.add(start + 1);
  } else if (token.kind === 'star') {
    for (let end = start; end <= input.length; end++) { tick(context); next.add(end); }
  } else {
    const once = position => {
      const result = new Set();
      for (const branch of token.branches) for (const end of reachable(branch, 0, position, input, context)) { tick(context); result.add(end); }
      return result;
    };
    if (token.operator === '!') {
      const excluded = once(start);
      for (let end = start; end <= input.length; end++) { tick(context); if (!excluded.has(end)) next.add(end); }
    } else {
      next = once(start);
      if (token.operator === '?' || token.operator === '*') next.add(start);
      if (token.operator === '+' || token.operator === '*') {
        const pending = [...next];
        for (let cursor = 0; cursor < pending.length; cursor++) {
          for (const end of once(pending[cursor])) if (!next.has(end)) { tick(context); next.add(end); pending.push(end); }
        }
      }
    }
  }
  const result = new Set();
  for (const end of next) for (const final of reachable(sequence, index + 1, end, input, context)) { tick(context); result.add(final); }
  context.memo.set(key, result); return result;
}
function normalize(value, options) {
  value = options.windows ? value.replaceAll('\\', '/') : value;
  return value.replace(/^\.\//, '').replace(/\/$/, '');
}
function compile(pattern, options) {
  bounded(pattern, 'Glob pattern');
  if (options.contains) throw new TypeError('Substring glob matching is unsupported');
  let negate = false;
  while (!options.nonegate && pattern.startsWith('!') && !pattern.startsWith('!(')) { negate = !negate; pattern = pattern.slice(1); }
  const alternatives = expand(normalize(pattern, options), !options.nobrace).map(value => {
    if (options.nocase) value = value.toLowerCase();
    return value.split('/').map(segment => segment === '**' && !options.noglobstar ? null : parseSegment(segment, options));
  });
  return (input, budget = { remaining: MAX_STEPS }) => {
    bounded(input, 'Path');
    input = normalize(options.format ? options.format(input) : input, options);
    if (options.nocase) input = input.toLowerCase();
    const matches = alternatives.some(parts => {
      const chunks = (options.basename || options.matchBase) && parts.length === 1 ? [input.split('/').at(-1)] : input.split('/');
      let positions = new Set([0]);
      for (const part of parts) {
        const next = new Set();
        for (const start of positions) {
          tick({ budget });
          if (part === null) {
            next.add(start);
            for (let end = start; end < chunks.length; end++) {
              tick({ budget });
              if ((!options.dot && chunks[end].startsWith('.')) || ['.', '..'].includes(chunks[end])) break;
              next.add(end + 1);
            }
          } else if (start < chunks.length && chunks[start] !== '.' && chunks[start] !== '..') {
            if (!options.dot && chunks[start].startsWith('.') && !(part.tokens[0]?.kind === 'literal' && part.tokens[0].value === '.')) continue;
            if (reachable(part, 0, 0, chunks[start], { budget, memo: new Map() }).has(chunks[start].length)) next.add(start + 1);
          }
        }
        positions = next;
      }
      return positions.has(chunks.length);
    });
    return negate ? !matches : matches;
  };
}
function picomatch(patterns, options = {}, returnState = false) {
  if (typeof patterns !== 'string' && !Array.isArray(patterns)) throw new TypeError('Expected a glob string or array');
  const list = typeof patterns === 'string' ? [patterns] : patterns;
  if (list.length > MAX_ALTERNATIVES) throw new RangeError('Too many glob patterns');
  const compiled = list.map(pattern => compile(pattern, options));
  const ignored = options.ignore ? picomatch(options.ignore, { ...options, ignore: undefined, onMatch: undefined, onResult: undefined }) : null;
  const matcher = (input, returnObject = false) => {
    bounded(input, 'Path');
    const output = options.format ? options.format(input) : input;
    const budget = { remaining: MAX_STEPS };
    let isMatch = compiled.some(fn => fn(input, budget));
    const result = { glob: patterns, input, output, isMatch, match: isMatch ? [output] : null, regex: null, posix: !!options.windows };
    options.onResult?.(result);
    if (isMatch && ignored?.(input)) { result.isMatch = isMatch = false; options.onIgnore?.(result); }
    if (isMatch) options.onMatch?.(result);
    return returnObject ? result : isMatch;
  };
  if (returnState) matcher.state = { input: patterns, negated: typeof patterns === 'string' && patterns.startsWith('!') };
  return matcher;
}
function scan(pattern, options = {}) {
  bounded(pattern, 'Glob pattern');
  let start = 0, negated = false;
  while (!options.nonegate && pattern[start] === '!' && pattern[start + 1] !== '(') { start++; negated = !negated; }
  if (pattern.slice(start, start + 2) === './') start += 2;
  const value = pattern.slice(start), parts = value.split('/'); let dynamic = parts.length;
  let isBrace = false, isBracket = false, isExtglob = false, isGlobstar = false;
  for (let i = 0; i < parts.length; i++) {
    let active = false;
    for (let j = 0; j < parts[i].length; j++) {
      const c = parts[i][j]; if (c === '\\') { j++; continue; }
      if ('*?{['.includes(c) || ('@+!'.includes(c) && parts[i][j + 1] === '(')) active = true;
      isBrace ||= c === '{'; isBracket ||= c === '['; isExtglob ||= '@?+*!'.includes(c) && parts[i][j + 1] === '(';
    }
    if (active && dynamic === parts.length) dynamic = i;
    isGlobstar ||= parts[i] === '**';
  }
  const base = parts.slice(0, dynamic).join('/'), glob = parts.slice(dynamic).join('/');
  return { input: pattern, prefix: pattern.slice(0, start), start, base, glob, isGlob: dynamic < parts.length, negated, negatedExtglob: value.startsWith('!('), isBrace, isBracket, isExtglob, isGlobstar, parts, slashes: [...value.matchAll(/\//g)].map(m => m.index), maxDepth: isGlobstar ? Infinity : parts.length };
}
function makeRe(pattern, options = {}) {
  // Consumers that require RegExp.source receive a deliberately limited compiler.
  // Full extglobs use the bounded matcher above; never emit nested quantifiers.
  bounded(pattern, 'Glob pattern');
  if (/(?<!\\)[@?+*!]\(/.test(pattern) || (!options.nonegate && pattern.startsWith('!'))) throw new TypeError('Complex glob requires the bounded matcher, not makeRe');
  const sources = expand(normalize(pattern, options), !options.nobrace).map(value => {
    let globstars = 0;
    return value.split('/').map((segment, index, segments) => {
      if (segment === '**' && !options.noglobstar) {
        if (++globstars > 1) throw new TypeError('Multiple globstars require the bounded matcher');
        const item = options.dot ? '[^/]+' : '(?!\\.)[^/]+';
        return index === segments.length - 1 ? `(?:${item}(?:/${item})*)?` : `(?:${item}/)*`;
      }
      let stars = 0, source = !options.dot && !segment.startsWith('.') ? '(?!\\.)' : '';
      for (let i = 0; i < segment.length; i++) {
        const c = segment[i];
        if (c === '\\' && i + 1 < segment.length) { source += segment[++i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); continue; }
        if (c === '*') { while (segment[i + 1] === '*') i++; if (++stars > 1) throw new TypeError('Multiple segment wildcards require the bounded matcher'); source += '[^/]*'; }
        else if (c === '?') source += '[^/]';
        else if (c === '[') throw new TypeError('Character classes require the bounded matcher');
        else source += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      }
      return source + (index < segments.length - 1 ? '/' : '');
    }).join('');
  });
  return new RegExp(`${options.contains ? '' : '^'}(?:${sources.join('|')})${options.contains ? '' : '$'}`, options.nocase ? 'i' : '');
}
Object.assign(picomatch, {
  isMatch: (input, patterns, options) => picomatch(patterns, options)(input),
  matchBase: (input, pattern, options) => picomatch(pattern, { ...options, basename: true })(input),
  scan, makeRe,
  parse: (pattern, options) => ({ input: pattern, output: makeRe(pattern, options).source }),
  test: (input, regex, options = {}) => { const output = options.format ? options.format(input) : input; regex.lastIndex = 0; const match = regex.exec(output); return { isMatch: !!match, match, output }; },
});
module.exports = picomatch;
