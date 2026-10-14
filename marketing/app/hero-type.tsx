"use client";

import { useEffect, useRef, useState } from "react";
import { Icon } from "./icons";

// Hero type motion. The real headline is in the server HTML and visible on first paint
// (CLAUDE.md rule 12); these only swap content afterwards, once, and reduced motion
// keeps the static headline. The <h1> carries an aria-label with the final wording, so
// screen readers and crawlers get the headline once and never the in-between glyphs.

const REDUCED = "(prefers-reduced-motion: reduce)";
const GLYPHS = "01<>/\\|=+*#%$&ABCDEFHKXZ";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const scramble = (n: number) => Array.from({ length: n }, () => GLYPHS[(Math.random() * GLYPHS.length) | 0]).join("");

/** Runs `play` once the element is on screen, unless the viewer asked for reduced motion. */
function useOnScreenOnce<T extends HTMLElement>(play: (alive: () => boolean) => Promise<void>, delay = 1600) {
  const ref = useRef<T>(null);
  const playRef = useRef(play);
  useEffect(() => { playRef.current = play; });
  useEffect(() => {
    const el = ref.current;
    if (!el || window.matchMedia(REDUCED).matches) return;
    let alive = true, started = false, timer = 0;
    const io = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting || started) return;
      started = true; io.disconnect();
      timer = window.setTimeout(() => { playRef.current(() => alive).catch(() => {}); }, delay);
    }, { threshold: 0.5 });
    io.observe(el);
    return () => { alive = false; io.disconnect(); clearTimeout(timer); };
  }, [delay]);
  return ref;
}

/**
 * A one-time decryption sweep across already-visible headline text: a cyan scan front moves
 * left to right, characters just ahead of it flicker into glyphs and resolve behind it.
 */
export function ScanText({ text, delay = 300 }: { text: string; delay?: number }) {
  const [settled, setSettled] = useState(text);
  const [noise, setNoise] = useState("");
  const [rest, setRest] = useState("");
  const [active, setActive] = useState(false);

  const ref = useOnScreenOnce<HTMLSpanElement>(async (alive) => {
    setActive(true);
    const steps = Math.max(18, text.length * 3);
    for (let step = 0; step <= steps; step++) {
      if (!alive()) return;
      const front = Math.round((step / steps) * text.length), win = Math.min(4, text.length - front);
      setSettled(text.slice(0, front)); setNoise(scramble(win).replace(/./g, (g, k) => (text[front + k] === " " ? " " : g))); setRest(text.slice(front + win));
      await sleep(28);
    }
    setSettled(text); setNoise(""); setRest("");
    if (alive()) setActive(false);
  }, delay);

  return (
    <span ref={ref} className={`type-scan${active ? " is-active" : ""}`}>
      {settled}<span className="type-noise">{noise}</span>{rest}
    </span>
  );
}

/**
 * One headline word that cycles through alternatives, decrypting each one in, and comes to
 * rest on the last (the word the server rendered).
 */
export function DecryptWord({ words, delay = 1900 }: { words: string[]; delay?: number }) {
  const final = words[words.length - 1];
  const [settled, setSettled] = useState(final);
  const [noise, setNoise] = useState("");
  const [active, setActive] = useState(false);

  const ref = useOnScreenOnce<HTMLSpanElement>(async (alive) => {
    setActive(true);
    let current = final;
    for (const word of words) {
      for (let n = current.length; n >= 0; n--) { if (!alive()) return; setSettled(current.slice(0, n)); setNoise(""); await sleep(38); }
      for (let step = 0; step <= word.length * 2; step++) {
        if (!alive()) return;
        const done = Math.min(word.length, Math.floor(step / 2));
        setSettled(word.slice(0, done)); setNoise(scramble(Math.min(3, word.length - done)));
        await sleep(34);
      }
      setNoise(""); current = word;
      await sleep(word === final ? 900 : 1300);
    }
    if (alive()) setActive(false);
  }, delay);

  return (
    <span ref={ref} className={`type-word${active ? " is-active" : ""}`}>
      {settled}<span className="type-noise">{noise}</span>
      <span className="type-caret" aria-hidden="true" />
    </span>
  );
}

type Step = [label: string, detail: string];
type Script = { ask: string; steps: Step[]; verdict: "ALLOW" | "BLOCK" | "REVIEW"; engine: string; action: string; reason: string };

// Each request runs the real decision chain: context, policy, authority, action.
const SCRIPTS: Script[] = [
  { ask: "Isolate ws-0412 if the token anomaly persists", steps: [["Context", "3 correlated signals"], ["Policy", "POL-SEC-007 allows"], ["Authority", "SOC lead, within scope"], ["Action", "isolate.host queued"]], verdict: "ALLOW", engine: "SECOPS", action: "isolate.host ws-0412", reason: "POL-SEC-007" },
  { ask: "Copy tenant-7 backups to us-east-1", steps: [["Context", "EU personal data"], ["Policy", "POL-DAT-002 residency"], ["Authority", "not delegable"], ["Action", "stopped, owner notified"]], verdict: "BLOCK", engine: "DATAOPS", action: "replicate eu to us", reason: "POL-DAT-002" },
  { ask: "Raise the fraud model GPU quota by 40%", steps: [["Context", "spend +40% this month"], ["Policy", "POL-FIN-009 needs approval"], ["Authority", "routed to CFO delegate"], ["Action", "held for review"]], verdict: "REVIEW", engine: "FINOPS", action: "gpu.quota +40%", reason: "to CFO delegate" },
];
const VERDICT_ICON = { ALLOW: "check", BLOCK: "block", REVIEW: "warning" } as const;

/**
 * Enterprise hero card: a request typed to the Decision Engine, then each gate resolving in
 * turn. Every verdict is also written to the evidence ledger. Demo data, decorative.
 */
export function AgentPrompt() {
  const [i, setI] = useState(0);
  const [typed, setTyped] = useState(SCRIPTS[0].ask);
  const [done, setDone] = useState(SCRIPTS[0].steps.length);
  const [typing, setTyping] = useState(false);
  const s = SCRIPTS[i];

  const ref = useOnScreenOnce<HTMLDivElement>(async (alive) => {
    for (let k = 1; alive(); k++) {
      const idx = k % SCRIPTS.length, sc = SCRIPTS[idx];
      setI(idx); setDone(0); setTyped(""); setTyping(true);
      for (let c = 1; c <= sc.ask.length; c++) { if (!alive()) return; setTyped(sc.ask.slice(0, c)); await sleep(26); }
      setTyping(false);
      for (let st = 1; st <= sc.steps.length; st++) { await sleep(520); if (!alive()) return; setDone(st); }
      window.dispatchEvent(new CustomEvent("basyrix:decision", { detail: { verdict: sc.verdict, engine: sc.engine, action: sc.action, reason: sc.reason, at: new Date().toLocaleTimeString("en-GB", { hour12: false }) } }));
      await sleep(3200);
    }
  }, 2400);

  const last = s.steps.length - 1;
  return (
    <div ref={ref} className="hero-float-card hero-float-card-top hero-agent" aria-hidden="true">
      <span>ASK THE DECISION ENGINE</span>
      <p className="hero-agent-ask">{typed}{typing ? <i className="type-caret" /> : null}</p>
      <ol>
        {s.steps.map(([label, detail], n) => {
          const state = n < done ? (n === last ? s.verdict.toLowerCase() : "ok") : n === done && !typing ? "run" : "wait";
          return (
            <li key={label} className={`is-${state}`}>
              <b>{state === "run" ? <i className="hero-agent-spin" /> : state === "wait" ? <i className="hero-agent-dot" /> : <Icon name={n === last ? VERDICT_ICON[s.verdict] : "check"} />}</b>
              <em>{label}</em>
              <span>{state === "wait" ? "" : detail}</span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
