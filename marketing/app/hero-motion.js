// Basyrix hero motion: one canvas engine shared by basyrix.com (Shield) and /enterprise.
// Shared grammar: signals move through checks, blocked ones burn off, what passes powers the
// Basyrix emblem and a firing neural core over a circuit floor.
// Rules it follows (CLAUDE.md): no pointer-driven motion, no purple, product motion first,
// pauses off screen, and prefers-reduced-motion gets the final state as a still.

const C = { red: "#EF4444", amber: "#F59E0B", blue: "#2A7BE0", cyan: "#37C3EC", ice: "#C9F7FF", navy: "#2C63D6", sky: "#5AA6FF" };
const rgba = (h, a) => { const n = parseInt(h.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; };
const rnd = (a, b) => a + Math.random() * (b - a);
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const ease = (t) => { t = clamp(t, 0, 1); return t * t * (3 - 2 * t); };
const pick = (a) => a[(Math.random() * a.length) | 0];
const shuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = (Math.random() * (i + 1)) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
const MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
const reducedQuery = () => window.matchMedia("(prefers-reduced-motion: reduce)");

const SPR = {};
function spr(c) {
  if (SPR[c]) return SPR[c];
  const s = document.createElement("canvas"); s.width = s.height = 32;
  const g = s.getContext("2d"); const gr = g.createRadialGradient(16, 16, 0, 16, 16, 16);
  gr.addColorStop(0, "#ffffff"); gr.addColorStop(0.16, c); gr.addColorStop(0.42, rgba(c, 0.32)); gr.addColorStop(1, rgba(c, 0));
  g.fillStyle = gr; g.fillRect(0, 0, 32, 32); return (SPR[c] = s);
}

// The Basyrix emblem (same geometry as app/spyshield-web/basyrix-emblem.svg).
const EM_W = 112, EM_H = 128;
const EMBLEM = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 112 128"><defs><linearGradient id="s" x1="0" y1="0" x2="0.3" y2="1"><stop offset="0" stop-color="#2E86E6"/><stop offset="1" stop-color="#0A3C9A"/></linearGradient><linearGradient id="b" gradientUnits="userSpaceOnUse" x1="38" y1="36" x2="50" y2="94"><stop offset="0" stop-color="#2A7BE0"/><stop offset="1" stop-color="#0F45A6"/></linearGradient><radialGradient id="n"><stop offset="0" stop-color="#C9F7FF"/><stop offset="0.4" stop-color="#3CCFF2"/><stop offset="1" stop-color="#1BA9D9" stop-opacity="0"/></radialGradient></defs><path d="M48 8 L5 26 V82 C5 96 30 112 55 124 C78 112 101 98 101 82 V72" fill="none" stroke="url(#s)" stroke-width="9" stroke-linejoin="round" stroke-linecap="round"/><g fill="none" stroke="#37C3EC" stroke-width="2" stroke-linecap="round" opacity="0.92"><path d="M54 5 L104 28 M54 5 L25 43 M54 5 V103"/><path d="M104 28 L88 60 L88 88 L54 103 L19 84 L25 43"/><path d="M25 43 L54 28 L82 43 L104 28 M54 28 L5 54"/><path d="M25 43 L88 88 M104 28 L19 84 M82 43 L88 60 M9 86 L19 84"/></g><g fill="none" stroke="url(#b)" stroke-width="6" stroke-linejoin="round" stroke-linecap="round"><path d="M38 38 V92"/><path d="M38 38 H58 C67 38 72 43.5 72 50 C72 56.5 67 62 58 62 H38"/><path d="M38 62 H61 C71 62 76 68.5 76 77 C76 85.5 71 92 61 92 H38"/></g><path d="M43 76 L53 87 L80 55" fill="none" stroke="#2F8BEA" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/><g fill="url(#n)"><circle cx="54" cy="5" r="7"/><circle cx="104" cy="28" r="8"/><circle cx="25" cy="43" r="6.5"/><circle cx="54" cy="28" r="6"/><circle cx="82" cy="43" r="6"/><circle cx="54" cy="54" r="5.5"/><circle cx="88" cy="60" r="7"/><circle cx="88" cy="88" r="7"/><circle cx="19" cy="84" r="6.5"/><circle cx="54" cy="103" r="7"/></g></svg>`;
const EM_NODES = [[54, 5], [104, 28], [25, 43], [54, 28], [82, 43], [54, 54], [88, 60], [88, 88], [19, 84], [54, 103]];
const EM_EDGES = [[0, 1], [0, 2], [1, 6], [6, 7], [7, 9], [9, 8], [8, 2], [2, 3], [3, 4], [4, 1], [2, 7], [1, 8], [4, 6], [0, 3], [3, 5], [5, 9]];
let emImg = null, emReady = null;
function emblem() {
  if (!emReady) {
    emImg = new Image();
    emReady = new Promise((res) => { emImg.onload = res; emImg.onerror = res; });
    emImg.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(EMBLEM);
  }
  return emReady;
}

function sampleEmblem(h, n) {
  const w = (h * EM_W) / EM_H, sw = Math.max(40, Math.round(w)), sh = Math.max(46, Math.round(h));
  const oc = document.createElement("canvas"); oc.width = sw; oc.height = sh;
  const g = oc.getContext("2d"); const pts = [];
  try {
    g.drawImage(emImg, 0, 0, sw, sh);
    const d = g.getImageData(0, 0, sw, sh).data, step = Math.max(1, Math.round(sh / 200));
    for (let y = 0; y < sh; y += step) for (let x = 0; x < sw; x += step) {
      const i = (y * sw + x) * 4;
      if (d[i + 3] > 140) { const G = d[i + 1], B = d[i + 2]; pts.push({ dx: x - sw / 2 + rnd(-0.5, 0.5) * step, dy: y - sh / 2 + rnd(-0.5, 0.5) * step, col: G > 175 ? C.cyan : B > 200 && G > 100 ? C.blue : C.navy }); }
    }
  } catch { /* geometric fallback below */ }
  if (pts.length < 200) {
    const k = h / EM_H;
    EM_EDGES.forEach(([a, b]) => { for (let t = 0; t <= 1; t += 0.03) pts.push({ dx: (EM_NODES[a][0] + (EM_NODES[b][0] - EM_NODES[a][0]) * t - EM_W / 2) * k, dy: (EM_NODES[a][1] + (EM_NODES[b][1] - EM_NODES[a][1]) * t - EM_H / 2) * k, col: C.cyan }); });
  }
  return shuffle(pts).slice(0, n);
}

// ---------------------------------------------------------------------------
// Shared core: emblem particles, neural plexus, circuit floor, rings, pulses
// ---------------------------------------------------------------------------
function makeCore(h) {
  const k = {
    slots: [], filled: [], settled: [], homers: [], em: null, logoA: 0, emA: 1, assembled: false, onAssembled: null, slotPtr: 0,
    pxNodes: [], pxLinks: [], pxNbr: [], pxFire: [], signals: [], pxAng: 0, fireAcc: 0, plexA: 0, PX: null,
    F: null, floorSegs: [], floorPulses: [], floorAcc: 0, floorA: 1, coreFlash: 0,
    rings: [], pulses: [], pulseAcc: 0, nodeGlow: new Array(EM_NODES.length).fill(0), sparks: [],
  };

  k.setEmblem = (cx, cy, eh, n) => { k.em = { cx, cy, h: eh, w: (eh * EM_W) / EM_H }; k.slots = sampleEmblem(eh, n); };
  k.emPt = (px, py) => [k.em.cx + (px / EM_W - 0.5) * k.em.w, k.em.cy + (py / EM_H - 0.5) * k.em.h];

  k.setPlexus = (cx, cy, R, K) => {
    k.PX = { cx, cy, R }; k.pxNodes = [];
    for (let i = 0; i < K; i++) {
      const u = Math.random() * 2 - 1, th = Math.random() * Math.PI * 2, rr = R * (0.55 + Math.random() * 0.45), s = Math.sqrt(1 - u * u);
      k.pxNodes.push({ x: Math.cos(th) * s * rr, y: u * rr * 0.8 - R * 0.08, z: Math.sin(th) * s * rr, sx: 0, sy: 0, sc: 1, d: 0.5 });
    }
    k.pxLinks = []; k.pxNbr = k.pxNodes.map(() => []);
    const th2 = (R * 0.42) ** 2;
    for (let i = 0; i < K; i++) {
      const c = [];
      for (let j = 0; j < K; j++) if (j !== i) { const a = k.pxNodes[i], b = k.pxNodes[j]; const d = (a.x - b.x) ** 2 + (a.y - b.y) ** 2 + (a.z - b.z) ** 2; if (d < th2) c.push([d, j]); }
      c.sort((a, b) => a[0] - b[0]);
      for (const [, j] of c.slice(0, 4)) if (!k.pxNbr[i].includes(j)) { k.pxNbr[i].push(j); k.pxNbr[j].push(i); k.pxLinks.push([i, j]); }
    }
    k.pxFire = new Array(K).fill(0); k.signals = [];
  };
  k.movePlexus = (cx, cy) => { if (k.PX) { k.PX.cx = cx; k.PX.cy = cy; } };
  function projectPlexus() {
    const ca = Math.cos(k.pxAng), sa = Math.sin(k.pxAng), ct = Math.cos(-0.18), st = Math.sin(-0.18), D = k.PX.R * 4;
    for (const n of k.pxNodes) {
      const x1 = n.x * ca + n.z * sa, z1 = -n.x * sa + n.z * ca, y2 = n.y * ct - z1 * st, z2 = n.y * st + z1 * ct, sc = D / (D - z2);
      n.sx = k.PX.cx + x1 * sc; n.sy = k.PX.cy + y2 * sc; n.sc = sc; n.d = (z2 / k.PX.R + 1) / 2;
    }
  }
  k.fire = (i, depth) => {
    k.pxFire[i] = 1;
    if (depth > 6 || k.signals.length > 260) return;
    for (const j of k.pxNbr[i]) if (Math.random() < (depth === 0 ? 0.9 : 0.5)) k.signals.push({ a: i, b: j, t: 0, d: depth + 1, sp: rnd(3.2, 5.2) });
  };
  k.burst = (n) => { if (!k.pxNodes.length) return; for (let i = 0; i < n; i++) k.fire((Math.random() * k.pxNodes.length) | 0, 0); };

  function fproj(X, Z) { return [k.F.cx + (X * k.F.fk) / Z, k.F.horizon + k.F.Hc / Z]; }
  k.setFloor = (cx, horizon, coreY, fk, xMax, clipX) => {
    const Hc = (h.H - horizon) * 1.15, Zc = Hc / Math.max(8, coreY - horizon);
    k.F = { cx, horizon, Hc, Zc, fk, zMax: 16, xMax };
    const segs = [];
    for (let Z = 1; Z < k.F.zMax; Z++) for (let X = -xMax; X < xMax; X++) {
      if (Math.random() < 0.5) segs.push([X, Z, X + 1, Z]);
      if (Math.random() < 0.5) segs.push([X, Z, X, Z + 1]);
    }
    k.floorSegs = segs.map((s) => {
      const [ax, ay] = fproj(s[0], s[1]), [bx, by] = fproj(s[2], s[3]);
      const zm = (s[1] + s[3]) / 2, xm = (s[0] + s[2]) / 2;
      let a = Math.pow(Math.max(0, 1 - (zm - 1) / (k.F.zMax - 1)), 1.4) * 0.22 + Math.exp(-(xm * xm + (zm - Zc) * (zm - Zc)) / 18) * 0.3;
      a *= clamp((Math.min(ax, bx) - clipX) / 160, 0, 1);
      return { ax, ay, bx, by, a };
    }).filter((s) => s.a > 0.015 && Math.max(s.ay, s.by) > horizon && Math.min(s.ay, s.by) < h.H + 4);
    k.floorPulses = [];
  };
  function floorPulsePos(p, d) {
    if (d <= p.lenA) return fproj(p.Xs - Math.sign(p.Xs) * d, p.Zs);
    return fproj(0, p.Zs + Math.sign(k.F.Zc - p.Zs) * Math.min(p.lenB, d - p.lenA));
  }

  k.reset = () => {
    k.filled = new Array(k.slots.length).fill(false); k.settled = []; k.homers = []; k.logoA = 0; k.assembled = false; k.slotPtr = 0;
    k.signals = []; k.pxFire.fill(0); k.floorPulses = []; k.coreFlash = 0; k.rings = []; k.pulses = []; k.nodeGlow.fill(0); k.sparks = [];
  };
  k.launch = (x, y, vx, vy, col, delay = 0) => {
    let slot = -1;
    if (!k.assembled) { while (k.slotPtr < k.slots.length && k.filled[k.slotPtr]) k.slotPtr++; if (k.slotPtr < k.slots.length) { slot = k.slotPtr; k.filled[slot] = true; } }
    const absorb = slot < 0;
    if (absorb) slot = (Math.random() * k.slots.length) | 0;
    k.homers.push({ x, y, vx, vy, col, slot, absorb, delay });
  };
  k.fillAll = (instant) => {
    for (let i = 0; i < k.slots.length; i++) if (!k.filled[i]) { k.filled[i] = true; k.settled.push({ slot: i, ph: rnd(0, 6.28), fade: instant ? 1 : 0 }); }
    k.homers.forEach((p) => { p.absorb = true; });
    k.assembled = true; if (instant) k.logoA = 1;
    if (!instant) { k.rings.push({ t: 0 }); k.rings.push({ t: -0.25 }); k.coreFlash = 1; k.burst(6); if (k.onAssembled) k.onAssembled(); }
  };

  k.step = (dt) => {
    if (k.em) for (let i = k.homers.length - 1; i >= 0; i--) {
      const p = k.homers[i];
      if (p.delay > 0) { p.delay -= dt; p.x += p.vx * dt; p.y += p.vy * dt; continue; }
      const s = k.slots[p.slot], tx = k.em.cx + s.dx, ty = k.em.cy + s.dy, kk = 15, c = 6.2;
      p.vx += ((tx - p.x) * kk - p.vx * c) * dt; p.vy += ((ty - p.y) * kk - p.vy * c) * dt;
      p.x += p.vx * dt; p.y += p.vy * dt;
      if ((tx - p.x) ** 2 + (ty - p.y) ** 2 < 2.5 && p.vx * p.vx + p.vy * p.vy < 900) {
        if (p.absorb) k.sparks.push({ x: tx, y: ty, vx: 0, vy: 0, life: 0.5, col: C.ice });
        else k.settled.push({ slot: p.slot, ph: rnd(0, 6.28), fade: 1 });
        k.homers.splice(i, 1);
      }
    }
    if (k.assembled) {
      k.logoA = Math.min(1, k.logoA + dt / 1.4);
      k.pulseAcc += dt;
      if (k.pulseAcc > 0.22) { k.pulseAcc = 0; const e = pick(EM_EDGES); k.pulses.push({ e: Math.random() < 0.5 ? e : [e[1], e[0]], t: 0 }); }
    }
    for (const q of k.settled) if (q.fade < 1) q.fade = Math.min(1, q.fade + dt * 1.5);
    for (let i = k.pulses.length - 1; i >= 0; i--) { const p = k.pulses[i]; p.t += dt / 0.8; if (p.t >= 1) { k.nodeGlow[p.e[1]] = 1; k.pulses.splice(i, 1); } }
    for (let i = 0; i < k.nodeGlow.length; i++) k.nodeGlow[i] *= Math.pow(0.08, dt);
    for (let i = k.rings.length - 1; i >= 0; i--) { k.rings[i].t += dt / 1.6; if (k.rings[i].t >= 1) k.rings.splice(i, 1); }
    for (let i = k.sparks.length - 1; i >= 0; i--) { const s = k.sparks[i]; s.x += s.vx * dt; s.y += s.vy * dt; s.life -= dt; if (s.life <= 0) k.sparks.splice(i, 1); }
    if (k.PX) {
      k.pxAng += dt * 0.11; projectPlexus();
      k.fireAcc += dt; if (k.fireAcc > (k.assembled ? 0.55 : 1.1)) { k.fireAcc = 0; k.fire((Math.random() * k.pxNodes.length) | 0, 0); }
      for (let i = k.signals.length - 1; i >= 0; i--) { const s = k.signals[i]; s.t += dt * s.sp; if (s.t >= 1) { k.signals.splice(i, 1); k.fire(s.b, s.d); } }
      for (let i = 0; i < k.pxFire.length; i++) k.pxFire[i] *= Math.pow(0.04, dt);
    }
    if (k.F) {
      k.floorAcc += dt;
      if (k.floorAcc > (k.assembled ? 0.3 : 0.55)) {
        k.floorAcc = 0;
        const dir = Math.random() < 0.5 ? -1 : 1, Zs = Math.max(1.2, Math.round(k.F.Zc + rnd(-2, 4))), Xs = dir * Math.round(rnd(5, k.F.xMax * 0.7));
        k.floorPulses.push({ Xs, Zs, lenA: Math.abs(Xs), lenB: Math.abs(Zs - k.F.Zc), t: 0, sp: rnd(7, 12) });
      }
      for (let i = k.floorPulses.length - 1; i >= 0; i--) {
        const p = k.floorPulses[i]; p.t += dt * p.sp;
        if (p.t >= p.lenA + p.lenB) { k.floorPulses.splice(i, 1); k.coreFlash = Math.min(1, k.coreFlash + 0.3); if (k.PX && Math.random() < 0.5) k.fire((Math.random() * k.pxNodes.length) | 0, 2); }
      }
    }
    k.coreFlash *= Math.pow(0.15, dt);
  };

  k.drawFloor = (ctx) => {
    if (!k.F || k.floorA <= 0) return;
    const T = h.T;
    ctx.save(); ctx.lineWidth = 1;
    for (const s of k.floorSegs) { ctx.strokeStyle = rgba(C.blue, s.a * k.floorA); ctx.beginPath(); ctx.moveTo(s.ax, s.ay); ctx.lineTo(s.bx, s.by); ctx.stroke(); }
    ctx.globalCompositeOperation = "lighter";
    for (const [r, spd, gap] of [[0.9, 0.5, 1.3], [1.6, -0.32, 1.1], [2.3, 0.2, 0.8]]) {
      if (r >= k.F.Zc - 0.3) continue;
      ctx.strokeStyle = rgba(C.cyan, (0.28 + k.coreFlash * 0.4) * k.floorA); ctx.lineWidth = 1.2; ctx.beginPath();
      for (let i = 0; i <= 72; i++) { const th = T * spd + (i / 72) * (Math.PI * 2 - gap); const [x, y] = fproj(Math.cos(th) * r * 1.6, k.F.Zc + Math.sin(th) * r); if (i) ctx.lineTo(x, y); else ctx.moveTo(x, y); }
      ctx.stroke();
    }
    const [cx, cy] = fproj(0, k.F.Zc), cs = k.F.fk * k.F.Zc * 0.42;
    ctx.globalAlpha = (0.45 + k.coreFlash * 0.45) * k.floorA;
    ctx.save(); ctx.translate(cx, cy); ctx.scale(1, 0.36); ctx.drawImage(spr(C.blue), -cs, -cs, cs * 2, cs * 2); ctx.restore();
    ctx.globalAlpha = (0.7 + k.coreFlash * 0.3) * k.floorA; ctx.drawImage(spr(C.ice), cx - cs * 0.2, cy - cs * 0.07, cs * 0.4, cs * 0.14);
    for (const p of k.floorPulses) for (let i = 0; i < 7; i++) {
      const d = p.t - i * 0.22; if (d < 0) break;
      const [x, y] = floorPulsePos(p, d); ctx.globalAlpha = (1 - i / 7) * 0.95 * k.floorA; const sz = 9 - i;
      ctx.drawImage(spr(i ? C.cyan : C.ice), x - sz / 2, y - sz / 2, sz, sz);
    }
    ctx.restore();
  };

  k.drawPlexus = (ctx) => {
    if (!k.PX || k.plexA <= 0.01) return;
    ctx.save(); ctx.lineWidth = 0.7; ctx.strokeStyle = rgba(C.sky, 0.11 * k.plexA); ctx.beginPath();
    for (const [i, j] of k.pxLinks) { const a = k.pxNodes[i], b = k.pxNodes[j]; ctx.moveTo(a.sx, a.sy); ctx.lineTo(b.sx, b.sy); }
    ctx.stroke(); ctx.globalCompositeOperation = "lighter";
    for (const s of k.signals) {
      const a = k.pxNodes[s.a], b = k.pxNodes[s.b], x = a.sx + (b.sx - a.sx) * s.t, y = a.sy + (b.sy - a.sy) * s.t;
      ctx.strokeStyle = rgba(C.cyan, 0.55 * k.plexA); ctx.lineWidth = 1.1; ctx.beginPath(); ctx.moveTo(a.sx, a.sy); ctx.lineTo(x, y); ctx.stroke();
      ctx.globalAlpha = k.plexA; ctx.drawImage(spr(C.ice), x - 4, y - 4, 8, 8); ctx.globalAlpha = 1;
    }
    for (let i = 0; i < k.pxNodes.length; i++) {
      const n = k.pxNodes[i], f = k.pxFire[i], sz = (2.5 + n.d * 3.5) * n.sc + f * 16;
      ctx.globalAlpha = Math.min(1, (0.25 + n.d * 0.5 + f) * k.plexA);
      ctx.drawImage(spr(f > 0.3 ? C.ice : C.cyan), n.sx - sz / 2, n.sy - sz / 2, sz, sz);
    }
    ctx.restore();
  };

  k.drawEmblem = (ctx) => {
    const T = h.T, em = k.em; if (!em) return;
    ctx.save(); ctx.globalCompositeOperation = "lighter";
    for (const p of k.homers) { ctx.globalAlpha = p.delay > 0 ? 0.7 : 1; ctx.drawImage(spr(p.col), p.x - 3, p.y - 3, 6, 6); }
    for (const s of k.sparks) { ctx.globalAlpha = Math.max(0, s.life * 2); ctx.drawImage(spr(s.col), s.x - 6, s.y - 6, 12, 12); }
    if (k.logoA > 0 && emImg && emImg.naturalWidth) {
      ctx.globalCompositeOperation = "source-over"; ctx.globalAlpha = 0.95 * ease(k.logoA) * k.emA;
      ctx.drawImage(emImg, em.cx - em.w / 2, em.cy - em.h / 2, em.w, em.h);
      ctx.globalCompositeOperation = "lighter";
    }
    const base = (k.assembled ? 1 - 0.55 * k.logoA : 1) * k.emA;
    for (const q of k.settled) {
      const s = k.slots[q.slot]; ctx.globalAlpha = base * q.fade * (0.7 + 0.3 * Math.sin(T * 2.2 + q.ph));
      ctx.drawImage(spr(s.col), em.cx + s.dx - 2.3, em.cy + s.dy - 2.3, 4.6, 4.6);
    }
    for (const p of k.pulses) {
      const [ax, ay] = k.emPt(...EM_NODES[p.e[0]]), [bx, by] = k.emPt(...EM_NODES[p.e[1]]), t = ease(p.t);
      for (let i = 0; i < 5; i++) { const tt = Math.max(0, t - i * 0.04); ctx.globalAlpha = (1 - i / 5) * 0.9 * k.emA; const sz = 12 - i * 2; ctx.drawImage(spr(C.ice), ax + (bx - ax) * tt - sz / 2, ay + (by - ay) * tt - sz / 2, sz, sz); }
    }
    for (let i = 0; i < EM_NODES.length; i++) if (k.nodeGlow[i] > 0.02) {
      const [x, y] = k.emPt(...EM_NODES[i]), sz = em.h * 0.14 * k.nodeGlow[i] + 6;
      ctx.globalAlpha = k.nodeGlow[i] * k.emA; ctx.drawImage(spr(C.cyan), x - sz / 2, y - sz / 2, sz, sz);
    }
    ctx.restore();
  };

  k.drawRings = (ctx, cx, cy, rx, ry) => {
    ctx.save();
    for (const r of k.rings) {
      if (r.t < 0) continue;
      const e = 1 - Math.pow(1 - r.t, 3);
      ctx.globalAlpha = (1 - r.t) * 0.6; ctx.strokeStyle = C.cyan; ctx.lineWidth = 1.5 + (1 - r.t) * 2;
      ctx.beginPath(); ctx.ellipse(cx, cy, rx * (0.9 + e * 0.5), ry * (0.9 + e * 0.5), 0, 0, Math.PI * 2); ctx.stroke();
    }
    ctx.restore();
  };
  return k;
}

// ---------------------------------------------------------------------------
// Runner: sizing, DPR, visibility, reduced motion
// ---------------------------------------------------------------------------
function run(canvas, factory) {
  const ctx = canvas.getContext("2d");
  const h = { canvas, ctx, W: 0, H: 0, T: 0, reduced: reducedQuery().matches };
  let scene = null, raf = 0, last = 0, visible = true, alive = true, ready = false;
  const layout = () => {
    const r = canvas.getBoundingClientRect(), dpr = Math.min(2, window.devicePixelRatio || 1);
    h.W = r.width; h.H = r.height;
    canvas.width = Math.max(1, Math.round(h.W * dpr)); canvas.height = Math.max(1, Math.round(h.H * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (scene) scene.layout();
  };
  const frame = (now) => {
    raf = 0; if (!alive || !visible || document.hidden || h.reduced) return;
    const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016); last = now;
    h.T += dt; scene.step(dt); scene.draw(); raf = requestAnimationFrame(frame);
  };
  const start = () => { if (ready && !raf && alive && visible && !document.hidden && !h.reduced) { last = 0; raf = requestAnimationFrame(frame); } };
  const still = () => { if (ready) { scene.finish(); scene.draw(); } };
  const mq = reducedQuery();
  const onReduced = () => { h.reduced = mq.matches; if (h.reduced) still(); else start(); };
  const onVis = () => start();
  const io = new IntersectionObserver(([e]) => { visible = e.isIntersecting; start(); });
  let rto = 0;
  const ro = new ResizeObserver(() => { clearTimeout(rto); rto = setTimeout(() => { layout(); if (ready) { if (h.reduced) still(); else scene.draw(); } }, 100); });
  mq.addEventListener("change", onReduced);
  document.addEventListener("visibilitychange", onVis);
  emblem().then(() => {
    if (!alive) return;
    scene = factory(h);
    layout(); scene.reset(); ready = true;
    if (h.reduced) still(); else { scene.draw(); start(); }
    io.observe(canvas); ro.observe(canvas);
  });
  return {
    get scene() { return scene; },
    redraw() { if (ready && h.reduced) still(); },
    destroy() {
      alive = false; cancelAnimationFrame(raf); io.disconnect(); ro.disconnect(); clearTimeout(rto);
      mq.removeEventListener("change", onReduced); document.removeEventListener("visibilitychange", onVis);
    },
  };
}

const rel = (el, canvas) => {
  const a = el.getBoundingClientRect(), b = canvas.getBoundingClientRect();
  return { x: a.left - b.left, y: a.top - b.top, w: a.width, h: a.height };
};

// ===========================================================================
// SHIELD: the watcher becomes the shield. Driven by the real scan demo state.
// ===========================================================================
const FAMILIES = [["Pegasus", "NSO Group"], ["Predator", "Intellexa"], ["Triangulation", "APT"], ["Hermit", "RCS Lab"], ["KingsPawn", "QuaDream"], ["Stalkerware", "180+ apps"], ["DevilsTongue", "Candiru"], ["Cellebrite", "Forensic"]];

export function mountShieldScene(canvas, getPhone) {
  let scan = { phase: "idle", progress: 0, scenario: "infected" };
  const runner = run(canvas, (h) => {
    const k = makeCore(h);
    let G = null, nodes = [], packets = [], snaps = [], probes = [], ripples = [], collapsed = false, probeAcc = 0, lid = 0, sweepPrev = 0, lastPhase = "idle";

    const measure = () => {
      const phone = getPhone();
      if (!phone) return false;
      const r = rel(phone, canvas);
      const cx = r.x + r.w / 2, cy = r.y + r.h / 2;
      if (!G) G = {};
      Object.assign(G, { cx, cy, pw: r.w, ph: r.h });
      if (k.em) { k.em.cx = cx; k.em.cy = cy; }
      k.movePlexus(cx, cy - r.h * 0.04);
      return true;
    };
    const wide = () => h.W >= 640;

    const sc = {};
    sc.layout = () => {
      if (!measure()) return;
      const { cx, cy, ph, pw } = G;
      G.EWh = Math.min(h.W * 0.48, ph * 1.05); G.EHh = Math.min(h.H * 0.5, ph * 0.72);
      G.rings = [ph * 0.56, ph * 0.63, ph * 0.7];
      if (wide()) {
        // four watchers either side of the phone, clear of its controls and of the copy column
        const off = pw * 0.5 + Math.min(84, h.W * 0.08), rows = [-0.3, -0.1, 0.1, 0.3], bow = [18, 0, 0, 18];
        nodes = FAMILIES.map((f, i) => {
          const side = i < 4 ? 1 : -1, r = i % 4, x = cx + side * (off + bow[r]), y = cy + rows[side > 0 ? r : 3 - r] * ph;
          return { name: f[0], vendor: f[1].toUpperCase(), side, ang: Math.atan2(y - cy, x - cx), x, y, checked: false, match: false, a: 0, pk: rnd(0, 0.3) };
        });
      } else nodes = [];
      const eh = Math.min(ph * 1.3, h.H * 0.96, (h.W * 1.05 * EM_H) / EM_W);
      k.setEmblem(cx, cy, eh, wide() ? 1300 : 800);
      k.setPlexus(cx, cy - ph * 0.04, Math.max(ph * 0.62, pw * 1.2), wide() ? 110 : 70);
      k.setFloor(cx, cy + ph * 0.32, cy + ph * 0.54, ph * 0.16, wide() ? 30 : 14, -1e9);
      if (collapsed) { k.reset(); nodes.forEach((n, i) => { n.checked = true; n.match = scan.scenario === "infected" && i === 0; n.a = n.match ? 0.6 : 0; }); k.fillAll(true); }
    };
    sc.reset = () => {
      packets = []; snaps = []; probes = []; ripples = []; collapsed = false; probeAcc = 0; sweepPrev = 0;
      nodes.forEach((n) => { n.checked = false; n.match = false; });
      k.reset(); k.plexA = 0; k.floorA = 0.3;
    };
    sc.finish = () => { // reduced motion: the resolved state, as a still
      measure(); collapsed = true; lid = 0; packets = []; snaps = [];
      nodes.forEach((n, i) => { n.checked = true; n.match = scan.scenario === "infected" && i === 0; n.a = n.match ? 0.6 : 0; });
      k.reset(); k.fillAll(true); k.plexA = 1; k.floorA = 1;
    };
    sc.setScan = (s) => {
      if (s.phase === "scanning" && lastPhase !== "scanning") { sc.reset(); lid = Math.max(lid, 0.6); }
      lastPhase = s.phase;
    };

    function phoneEdge(tx, ty) {
      const dx = tx - G.cx, dy = ty - G.cy, t = Math.min(G.pw / 2 / Math.abs(dx || 1e-6), G.ph / 2 / Math.abs(dy || 1e-6));
      return [G.cx + dx * t, G.cy + dy * t];
    }
    function tendril(n) {
      const [sx, sy] = phoneEdge(n.x, n.y), mx = (sx + n.x) / 2, my = (sy + n.y) / 2, nx = -(n.y - sy), ny = n.x - sx, l = Math.hypot(nx, ny) || 1;
      return [sx, sy, mx + (nx / l) * 26, my + (ny / l) * 26, n.x, n.y];
    }
    const qpt = (c, t) => { const u = 1 - t; return [u * u * c[0] + 2 * u * t * c[2] + t * t * c[4], u * u * c[1] + 2 * u * t * c[3] + t * t * c[5]]; };
    const inShield = (x, y) => ((x - k.em.cx) / (k.em.w * 0.56)) ** 2 + ((y - k.em.cy) / (k.em.h * 0.53)) ** 2 <= 1;
    function ripple(x, y) {
      ripples.push({ a: Math.atan2((y - k.em.cy) / (k.em.h * 0.53), (x - k.em.cx) / (k.em.w * 0.56)), t: 0 });
      for (let s = 0; s < 10; s++) k.sparks.push({ x, y, vx: rnd(-90, 90), vy: rnd(-90, 90), life: rnd(0.3, 0.6), col: C.cyan });
    }

    sc.step = (dt) => {
      if (!G || !measure()) return;
      const phase = scan.phase, infected = scan.scenario === "infected";
      // the eye is open while it is watching or being scanned, and closes once the shield forms
      lid = collapsed ? Math.max(0, lid - dt / 0.8) : Math.min(1, lid + dt / 1.0);
      nodes.forEach((n, i) => {
        if (collapsed) n.a = n.match ? Math.max(0.6, n.a - dt) : Math.max(0, n.a - dt * 1.5);
        else n.a = Math.min(1, n.a + dt * clamp((h.T - 0.3 - i * 0.08) * 3, 0, 3));
      });
      if (phase === "scanning") {
        const sw = scan.progress * Math.PI * 2;
        nodes.forEach((n, i) => {
          if (n.checked) return;
          let r = n.ang + Math.PI / 2; r = ((r % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
          if (sw >= r && sweepPrev <= sw) {
            n.checked = true;
            if (infected && i === 0) n.match = true;
            else {
              const c = tendril(n);
              for (let s = 0; s < 24; s++) { const [x, y] = qpt(c, Math.random()); snaps.push({ x, y, vx: rnd(-40, 40), vy: rnd(-40, 40), life: rnd(0.4, 0.9), col: Math.random() < 0.5 ? C.red : C.amber }); }
              packets = packets.filter((p) => p.n !== n);
            }
          }
        });
        sweepPrev = sw;
      }
      if (!collapsed && phase !== "done") nodes.forEach((n) => {
        if (n.checked && !n.match) return; n.pk -= dt;
        if (n.pk <= 0) { n.pk = rnd(0.25, 0.5); packets.push({ n, t: 0, sp: rnd(0.55, 0.85) }); }
      });
      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i]; p.t += dt * p.sp;
        if (collapsed) { const [x, y] = qpt(tendril(p.n), p.t); if (!inShield(x, y)) { if (Math.random() < 0.5) ripple(x, y); packets.splice(i, 1); continue; } }
        if (p.t >= 1) packets.splice(i, 1);
      }
      for (let i = snaps.length - 1; i >= 0; i--) { const s = snaps[i]; s.x += s.vx * dt; s.y += s.vy * dt; s.life -= dt; if (s.life <= 0) snaps.splice(i, 1); }
      // the scan is done: the watcher's own network re-forms as the Basyrix shield
      if (!collapsed && phase === "done") {
        collapsed = true;
        nodes.forEach((n, i) => { if (!n.checked) { n.checked = true; n.match = infected && i === 0; } });
        for (let i = 0; i < k.slots.length; i++) {
          const r = Math.random(); let x, y, col = Math.random() < 0.6 ? C.amber : C.red;
          if (r < 0.75 || !nodes.length) { const a = rnd(0, Math.PI * 2), rr = pick(G.rings); x = G.cx + Math.cos(a) * rr * (G.EWh / G.EHh > 1 ? 1.15 : 1); y = G.cy + Math.sin(a) * rr; }
          else { const n = pick(nodes); x = n.x + rnd(-8, 8); y = n.y + rnd(-8, 8); col = C.red; }
          k.launch(x, y, rnd(-20, 20), rnd(-20, 20), col, rnd(0, 0.45));
        }
      }
      if (collapsed && !k.assembled && (k.homers.length === 0 || k.settled.length >= k.slots.length * 0.97)) k.fillAll(false);
      if (collapsed) { k.plexA = Math.min(1, k.plexA + dt * 0.6); k.floorA = Math.min(1, k.floorA + dt * 0.6); }
      if (k.assembled) {
        probeAcc += dt;
        if (probeAcc > 3.6) {
          probeAcc = 0; const a = rnd(0, Math.PI * 2), R = Math.max(h.W, h.H) * 0.7;
          probes.push({ x: G.cx + Math.cos(a) * R, y: G.cy + Math.sin(a) * R, sp: rnd(240, 320) });
        }
      }
      for (let i = probes.length - 1; i >= 0; i--) {
        const p = probes[i], dx = G.cx - p.x, dy = G.cy - p.y, d = Math.hypot(dx, dy) || 1;
        p.x += (dx / d) * p.sp * dt; p.y += (dy / d) * p.sp * dt;
        if (inShield(p.x, p.y)) { ripple(p.x, p.y); k.burst(2); probes.splice(i, 1); }
      }
      for (let i = ripples.length - 1; i >= 0; i--) { ripples[i].t += dt / 0.9; if (ripples[i].t >= 1) ripples.splice(i, 1); }
      k.step(dt);
    };

    function lidPath(ctx, o) {
      const { cx, cy, EWh, EHh } = G;
      ctx.beginPath(); ctx.moveTo(cx - EWh, cy);
      ctx.quadraticCurveTo(cx, cy - 2 * EHh * o, cx + EWh, cy);
      ctx.quadraticCurveTo(cx, cy + 2 * EHh * o, cx - EWh, cy); ctx.closePath();
    }
    function drawEye(ctx) {
      const o = ease(lid), T = h.T; if (o <= 0.01) return;
      const scanning = scan.phase === "scanning";
      ctx.save();
      ctx.globalCompositeOperation = "lighter"; ctx.globalAlpha = 0.4 * o;
      const pg = G.ph * 0.75; ctx.drawImage(spr(scan.scenario === "infected" && scanning ? C.red : C.amber), G.cx - pg, G.cy - pg, pg * 2, pg * 2);
      ctx.globalCompositeOperation = "source-over"; ctx.globalAlpha = 1;
      const lids = wide(); if (lids) { ctx.save(); lidPath(ctx, o); ctx.clip(); }
      const rot = [T * 0.25, -T * 0.16, T * 0.1], sx = G.EWh / G.EHh > 1 ? 1.15 : 1;
      G.rings.forEach((r, i) => {
        ctx.save(); ctx.translate(G.cx, G.cy); ctx.scale(sx, 1); ctx.rotate(rot[i]);
        ctx.strokeStyle = rgba(i === 1 ? C.red : C.amber, (0.34 - i * 0.06) * o);
        if (i === 0) { ctx.setLineDash([2, 7]); ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(0, 0, r, 0, Math.PI * 2); ctx.stroke(); }
        else if (i === 1) { ctx.lineWidth = 1.2; for (let s = 0; s < 6; s++) { ctx.beginPath(); ctx.arc(0, 0, r, (s * Math.PI) / 3, (s * Math.PI) / 3 + Math.PI / 4.5); ctx.stroke(); } }
        else { ctx.lineWidth = 1; for (let s = 0; s < 72; s++) { const a = (s * Math.PI) / 36, l = s % 6 ? 5 : 12; ctx.beginPath(); ctx.moveTo(Math.cos(a) * r, Math.sin(a) * r); ctx.lineTo(Math.cos(a) * (r + l), Math.sin(a) * (r + l)); ctx.stroke(); } }
        ctx.restore();
      });
      if (scanning) {
        const sw = -Math.PI / 2 + scan.progress * Math.PI * 2, R = Math.max(G.EWh, G.EHh) * 1.1;
        const grd = ctx.createRadialGradient(G.cx, G.cy, G.ph * 0.3, G.cx, G.cy, R);
        grd.addColorStop(0, rgba(C.cyan, 0.2)); grd.addColorStop(1, rgba(C.cyan, 0));
        ctx.fillStyle = grd; ctx.beginPath(); ctx.moveTo(G.cx, G.cy); ctx.arc(G.cx, G.cy, R, sw - 0.55, sw); ctx.closePath(); ctx.fill();
        ctx.strokeStyle = rgba(C.cyan, 0.8); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(G.cx, G.cy); ctx.lineTo(G.cx + Math.cos(sw) * R, G.cy + Math.sin(sw) * R); ctx.stroke();
      }
      if (lids) {
        ctx.restore(); lidPath(ctx, o);
        const lg = ctx.createLinearGradient(G.cx - G.EWh, 0, G.cx + G.EWh, 0);
        lg.addColorStop(0, rgba(C.amber, 0)); lg.addColorStop(0.3, rgba(C.amber, 0.5 * o)); lg.addColorStop(0.7, rgba(C.red, 0.5 * o)); lg.addColorStop(1, rgba(C.red, 0));
        ctx.strokeStyle = lg; ctx.lineWidth = 1.5; ctx.stroke();
      }
      ctx.restore();
    }
    function drawTendrils(ctx) {
      ctx.save();
      nodes.forEach((n) => {
        if (n.a <= 0.01 || (n.checked && !n.match)) return;
        const c = tendril(n);
        ctx.strokeStyle = rgba(C.red, n.a * (n.match ? 0.9 : 0.45)); ctx.lineWidth = n.match ? 1.6 : 1;
        ctx.setLineDash(n.match ? [] : [3, 5]); ctx.lineDashOffset = -h.T * 30; ctx.beginPath();
        if (collapsed && n.match) { // cut where the shield begins
          let t = 1; for (let s = 0; s <= 40; s++) { const [x, y] = qpt(c, s / 40); if (!inShield(x, y)) { t = s / 40; break; } }
          const [bx, by] = qpt(c, t); for (let s = t, j = 0; s <= 1.0001; s += 0.04, j++) { const [x, y] = qpt(c, s); if (j) ctx.lineTo(x, y); else ctx.moveTo(x, y); }
          ctx.stroke(); ctx.setLineDash([]); ctx.strokeStyle = rgba(C.red, 0.95); ctx.lineWidth = 2; const s = 6;
          ctx.beginPath(); ctx.moveTo(bx - s, by - s); ctx.lineTo(bx + s, by + s); ctx.moveTo(bx + s, by - s); ctx.lineTo(bx - s, by + s); ctx.stroke();
        } else { ctx.moveTo(c[0], c[1]); ctx.quadraticCurveTo(c[2], c[3], c[4], c[5]); ctx.stroke(); }
      });
      ctx.setLineDash([]); ctx.globalCompositeOperation = "lighter";
      for (const p of packets) { const [x, y] = qpt(tendril(p.n), p.t); ctx.globalAlpha = p.n.a; ctx.drawImage(spr(C.red), x - 4, y - 4, 8, 8); }
      for (const s of snaps) { ctx.globalAlpha = Math.max(0, s.life); ctx.drawImage(spr(s.col), s.x - 4, s.y - 4, 8, 8); }
      ctx.restore();
    }
    function drawNodes(ctx) {
      ctx.save();
      nodes.forEach((n) => {
        if (n.a <= 0.01) return;
        const live = !n.checked || n.match, col = n.checked && !n.match ? C.cyan : C.red;
        ctx.globalCompositeOperation = "lighter"; ctx.globalAlpha = n.a * (live ? 0.9 : 0.6);
        const sz = live ? 22 + 4 * Math.sin(h.T * 5) : 14; ctx.drawImage(spr(col), n.x - sz / 2, n.y - sz / 2, sz, sz);
        ctx.globalCompositeOperation = "source-over"; ctx.globalAlpha = n.a;
        const tag = n.match ? (collapsed ? "CONTAINED" : "MATCH") : n.checked ? "CLEAR" : n.vendor;
        ctx.font = `600 11px ${MONO}`; const w1 = ctx.measureText(n.name).width;
        ctx.font = `500 9px ${MONO}`; const w2 = ctx.measureText(tag).width; ctx.font = `600 11px ${MONO}`;
        // labels point away from the phone, and never past the visible edge of the page
        const visRight = window.innerWidth - canvas.getBoundingClientRect().left - 8;
        const lx = n.side > 0 ? Math.min(n.x + 14, visRight - Math.max(w1, w2)) : n.x - 14 - Math.max(w1, w2);
        ctx.fillStyle = n.checked && !n.match ? "rgba(195,207,219,.72)" : "#F4F7FA"; ctx.fillText(n.name, lx, n.y - 1);
        ctx.font = `500 9px ${MONO}`; ctx.fillStyle = n.match ? C.red : n.checked ? C.cyan : "#8391A7"; ctx.fillText(tag, lx, n.y + 11);
        if (n.checked && !n.match) { ctx.strokeStyle = "rgba(195,207,219,.5)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(lx, n.y - 5); ctx.lineTo(lx + w1, n.y - 5); ctx.stroke(); }
      });
      ctx.restore();
    }
    function drawShieldFx(ctx) {
      ctx.save(); ctx.globalCompositeOperation = "lighter";
      for (const p of probes) {
        const d = Math.hypot(G.cx - p.x, G.cy - p.y) || 1, ux = (G.cx - p.x) / d, uy = (G.cy - p.y) / d;
        for (let i = 0; i < 6; i++) { ctx.globalAlpha = 1 - i / 6; const s = 9 - i; ctx.drawImage(spr(C.red), p.x - ux * i * 6 - s / 2, p.y - uy * i * 6 - s / 2, s, s); }
      }
      ctx.restore(); ctx.save();
      for (const r of ripples) {
        ctx.globalAlpha = 1 - r.t; ctx.strokeStyle = C.cyan; ctx.lineWidth = 2.5 * (1 - r.t) + 0.5; const s2 = 1 + r.t * 0.08;
        ctx.beginPath(); ctx.ellipse(k.em.cx, k.em.cy, k.em.w * 0.56 * s2, k.em.h * 0.53 * s2, 0, r.a - 0.5, r.a + 0.5); ctx.stroke();
      }
      ctx.restore();
    }
    sc.draw = () => {
      const ctx = h.ctx; ctx.clearRect(0, 0, h.W, h.H);
      if (!G || !k.em) return;
      k.drawFloor(ctx); drawEye(ctx); k.drawPlexus(ctx); drawTendrils(ctx); k.drawEmblem(ctx); drawNodes(ctx); drawShieldFx(ctx);
      k.drawRings(ctx, k.em.cx, k.em.cy, k.em.w * 0.5, k.em.h * 0.48);
    };
    return sc;
  });
  return {
    setScan(phase, progress, scenario) {
      const changed = scenario !== scan.scenario || phase !== scan.phase;
      scan = { phase, progress, scenario };
      if (runner.scene) runner.scene.setScan(scan);
      if (changed) runner.redraw();
    },
    destroy: () => runner.destroy(),
  };
}

// ===========================================================================
// ENTERPRISE: signals pass Signal, Policy and Action gates into the live product
// ===========================================================================
const ALLOW = [["SECOPS", "isolate.host ws-0412", "POL-SEC-007"], ["FINOPS", "rightsize.vm eu-west-2", "POL-FIN-003"], ["DATAOPS", "quarantine.blob tenant-7", "POL-DAT-011"], ["GOVOPS", "approve.change CR-2291", "POL-GOV-001"], ["SECOPS", "revoke.session oidc-7f3a", "POL-SEC-012"]];
const REVIEW = [["FINOPS", "gpu.quota +40%", "to CFO delegate"], ["SECOPS", "disable.account exec-tier", "to SOC lead"], ["GOVOPS", "policy.change P-114", "to Policy Council"]];
const BLOCK = [["DATAOPS", "replicate eu to us", "POL-DAT-002"], ["GOVOPS", "deploy.model unapproved", "POL-GOV-004"], ["SECOPS", "egress.unknown host", "POL-SEC-021"]];
const GATES = [["01 SIGNAL", "INGESTED"], ["02 POLICY", "EVALUATED"], ["03 ACTION", "GOVERNED"]];
const GCOL = [C.blue, C.sky, C.cyan];
const LANES = [0.2, 0.4, 0.6, 0.8];

export function mountEnterpriseScene(canvas, { getFrame, getCopy, onDecision }) {
  const runner = run(canvas, (h) => {
    const k = makeCore(h);
    let L = null, parts = [], flash = [0, 0, 0], spawnAcc = 0, lastLog = -9, ringAcc = 0, hitT = -9;
    const emit = (v, row) => { if (onDecision) onDecision({ verdict: v, engine: row[0], action: row[1], reason: row[2] }); };
    const logMaybe = (v, force) => { if (!force && h.T - lastLog < 1.2) return; lastLog = h.T; emit(v, pick(v === "ALLOW" ? ALLOW : v === "REVIEW" ? REVIEW : BLOCK)); };

    const sc = {};
    sc.layout = () => {
      const frame = getFrame(), copy = getCopy(); if (!frame || !copy) return;
      const f = rel(frame, canvas), c = rel(copy, canvas);
      const a0 = c.x + c.w + 12, a1 = f.x + 4;
      const lane = a1 - a0 >= 150 && f.x > c.x + c.w;
      L = { lane, f, a0, a1, c0: f.y + f.h * 0.18, c1: f.y + f.h * 0.86, gates: [0.2, 0.52, 0.84].map((t) => a0 + (a1 - a0) * t) };
      const fcx = f.x + f.w / 2, fcy = f.y + f.h / 2;
      k.setPlexus(fcx, fcy, f.w * 0.62, lane ? 120 : 70);
      k.setFloor(fcx, f.y + f.h * 0.8, f.y + f.h + 30, f.w * 0.07, 30, lane ? a0 : -1e9);
      k.plexA = 1; k.floorA = 1; k.assembled = true; // the control plane is already online
      parts = [];
      if (lane) for (let i = 0; i < 90; i++) spawn(a0 + Math.random() * (a1 - a0));
    };
    const map = (a, cn) => [a, L.c0 + cn * (L.c1 - L.c0)];
    function spawn(a) {
      parts.push({ s: 0, a, cn: rnd(-0.2, 1.2), va: rnd(70, 120), ph: rnd(0, 6.28), f: rnd(0.6, 1.5), col: pick([C.blue, C.amber, C.red, C.cyan, C.sky]), gi: 0, lane: -1, hold: 0, x: 0, y: 0, vx: 0, vy: 0, life: 0, sz: rnd(4, 6) });
      const p = parts[parts.length - 1]; while (p.gi < 3 && p.a > L.gates[p.gi]) { p.gi++; p.lane = (Math.random() * 4) | 0; p.col = C.cyan; }
    }
    function burn(p, gi) {
      p.s = 1; p.life = 0.75; p.col = C.red; const [x, y] = map(p.a, p.cn); p.x = x; p.y = y;
      p.vx = -p.va * rnd(0.3, 0.6); p.vy = rnd(50, 120) * (Math.random() < 0.5 ? -1 : 1); flash[gi] = Math.min(1, flash[gi] + 0.12);
    }
    sc.reset = () => { flash = [0, 0, 0]; spawnAcc = 0; };
    sc.finish = () => { parts = []; };
    sc.step = (dt) => {
      if (!L) return;
      const T = h.T, g = L.gates;
      if (L.lane) {
        spawnAcc += 26 * dt;
        while (spawnAcc >= 1) { spawn(L.a0 - rnd(0, 10)); spawnAcc--; }
        for (let i = parts.length - 1; i >= 0; i--) {
          const p = parts[i];
          if (p.s === 0) {
            if (p.hold > 0) { p.hold -= dt; if (p.hold <= 0) { if (Math.random() < 0.8) { p.col = C.cyan; flash[1] = Math.min(1, flash[1] + 0.2); } else burn(p, 1); } continue; }
            p.a += p.va * dt;
            if (p.lane >= 0) p.cn += (LANES[p.lane] - p.cn) * Math.min(1, dt * 1.6); else p.cn += Math.sin(T * p.f + p.ph) * 0.03 * dt;
            if (p.gi < 3 && p.a >= g[p.gi]) {
              const gi = p.gi; p.gi++;
              if (gi === 0) { p.lane = (Math.random() * 4) | 0; p.col = C.blue; flash[0] = Math.min(1, flash[0] + 0.04); }
              else if (gi === 1) {
                const r = Math.random();
                if (r < 0.2) { burn(p, 1); if (Math.random() < 0.25) logMaybe("BLOCK"); continue; }
                if (r < 0.3) { p.col = C.amber; p.hold = rnd(0.9, 1.9); p.a = g[1]; if (Math.random() < 0.3) logMaybe("REVIEW"); continue; }
                p.col = C.cyan; flash[1] = Math.min(1, flash[1] + 0.04);
              } else { p.col = Math.random() < 0.6 ? C.cyan : C.ice; p.va *= 1.3; flash[2] = Math.min(1, flash[2] + 0.05); }
            }
            if (p.a >= L.a1) { parts.splice(i, 1); hitT = T; if (Math.random() < 0.12) logMaybe("ALLOW"); continue; }
          } else { p.x += p.vx * dt; p.y += p.vy * dt; p.vx *= Math.pow(0.2, dt); p.vy *= Math.pow(0.2, dt); p.life -= dt; if (p.life <= 0) parts.splice(i, 1); }
        }
      } else if (T - lastLog > 3) logMaybe(pick(["ALLOW", "ALLOW", "REVIEW", "BLOCK"]), true);
      ringAcc += dt; if (ringAcc > 5) { ringAcc = 0; k.rings.push({ t: 0 }); k.burst(3); }
      for (let i = 0; i < 3; i++) flash[i] *= Math.pow(0.05, dt);
      const frame = getFrame(); if (frame) frame.classList.toggle("is-receiving", T - hitT < 0.12);
      k.step(dt);
    };
    function drawGates(ctx) {
      ctx.save(); ctx.font = `600 10px ${MONO}`;
      for (let i = 0; i < 3; i++) {
        const col = GCOL[i], [x0, y0] = map(L.gates[i], -0.12), [x1, y1] = map(L.gates[i], 1.12);
        const gr = ctx.createLinearGradient(x0, y0, x1, y1), b = 0.3 + flash[i] * 0.7;
        gr.addColorStop(0, rgba(col, 0)); gr.addColorStop(0.15, rgba(col, b)); gr.addColorStop(0.85, rgba(col, b)); gr.addColorStop(1, rgba(col, 0));
        ctx.strokeStyle = gr; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(x0, y0); ctx.lineTo(x1, y1); ctx.stroke();
        if (!h.reduced) {
          const sp = (h.T * 0.22 + i * 0.27) % 1, [sx, sy] = map(L.gates[i], sp * 1.24 - 0.12), [ex, ey] = map(L.gates[i], sp * 1.24 - 0.04);
          const sg = ctx.createLinearGradient(sx, sy, ex, ey); sg.addColorStop(0, rgba(col, 0)); sg.addColorStop(1, "rgba(255,255,255,.8)");
          ctx.strokeStyle = sg; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(sx, sy); ctx.lineTo(ex, ey); ctx.stroke();
        }
        ctx.save(); ctx.translate(x1 + 5, y1 - 2); ctx.rotate(-Math.PI / 2);
        ctx.fillStyle = "rgba(230,238,247,.86)"; ctx.fillText(GATES[i][0], 0, 0);
        ctx.fillStyle = rgba(col, 0.95); ctx.fillText(GATES[i][1], ctx.measureText(GATES[i][0]).width + 8, 0); ctx.restore();
      }
      ctx.restore();
    }
    sc.draw = () => {
      const ctx = h.ctx; ctx.clearRect(0, 0, h.W, h.H); if (!L) return;
      k.drawFloor(ctx); k.drawPlexus(ctx);
      if (L.lane) {
        drawGates(ctx);
        ctx.save(); ctx.globalCompositeOperation = "lighter";
        for (const p of parts) {
          let x, y, al;
          if (p.s === 0) { [x, y] = map(p.a, p.cn); al = clamp((p.a - L.a0 + 10) / 60, 0, 1); if (p.hold > 0) al = 0.6 + 0.4 * Math.sin(h.T * 12); }
          else { x = p.x; y = p.y; al = Math.max(0, p.life / 0.75); }
          if (al <= 0) continue;
          ctx.globalAlpha = al * 0.9; const s = p.sz * (p.s === 1 ? 1.3 : 1); ctx.drawImage(spr(p.col), x - s / 2, y - s / 2, s, s);
        }
        ctx.restore();
      }
      k.drawRings(ctx, L.f.x + L.f.w / 2, L.f.y + L.f.h / 2, L.f.w * 0.55, L.f.h * 0.6);
    };
    return sc;
  });
  return { destroy: () => runner.destroy() };
}
