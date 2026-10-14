"use client";

import { useEffect, useRef, useState } from "react";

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
