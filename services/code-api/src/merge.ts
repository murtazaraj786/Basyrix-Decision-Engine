/** Three-way merge by line, for bringing newer pushes under a draft. */
interface Hunk {
  from: number;
  to: number;
  lines: string[];
}

/** What turns `a` into `b`, as replaced ranges of `a`. Null when the changed part is too large to compare. */
function hunks(a: string[], b: string[]): Hunk[] | null {
  let s = 0;
  let e = 0;
  while (s < a.length && s < b.length && a[s] === b[s]) s++;
  while (e < a.length - s && e < b.length - s && a[a.length - 1 - e] === b[b.length - 1 - e]) e++;
  const x = a.slice(s, a.length - e);
  const y = b.slice(s, b.length - e);
  if (x.length * y.length > 4_000_000) return null;
  const w = y.length + 1;
  const t = new Uint32Array((x.length + 1) * w);
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) t[i * w + j] = x[i] === y[j] ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
  const out: Hunk[] = [];
  let i = 0;
  let j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) {
      i++;
      j++;
      continue;
    }
    const h: Hunk = { from: s + i, to: s + i, lines: [] };
    while ((i < x.length || j < y.length) && !(i < x.length && j < y.length && x[i] === y[j])) {
      if (j >= y.length || (i < x.length && t[(i + 1) * w + j] >= t[i * w + j + 1])) i++;
      else h.lines.push(y[j++]);
    }
    h.to = s + i;
    out.push(h);
  }
  return out;
}

/** Null when both sides changed the same or touching lines, which only a person can settle. */
export function merge3(base: string, ours: string, theirs: string): string | null {
  const b = base.split("\n");
  const mine = hunks(b, ours.split("\n"));
  const other = hunks(b, theirs.split("\n"));
  if (!mine || !other) return null;
  const all: Hunk[] = [...mine];
  for (const h of other) {
    const hit = mine.find((m) => m.from <= h.to && h.from <= m.to);
    if (!hit) all.push(h);
    else if (hit.from !== h.from || hit.to !== h.to || hit.lines.join("\n") !== h.lines.join("\n") || hit.lines.length !== h.lines.length) return null;
  }
  const out = [...b];
  for (const h of all.sort((p, q) => q.from - p.from)) out.splice(h.from, h.to - h.from, ...h.lines);
  return out.join("\n");
}
