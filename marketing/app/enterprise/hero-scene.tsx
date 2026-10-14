"use client";

import { useEffect, useRef, useState } from "react";
import { mountEnterpriseScene } from "../hero-motion";

type Decision = { verdict: "ALLOW" | "REVIEW" | "BLOCK"; engine: string; action: string; reason: string; at: string };

const EVENT = "basyrix:decision";
const stamp = () => new Date().toLocaleTimeString("en-GB", { hour12: false });

// Canvas behind the enterprise hero: signals pass the Signal, Policy and Action gates and
// stream into the live product capture, over the same neural core and circuit floor the
// Basyrix Shield hero uses. It reads layout from the copy column and the product frame.
export function EnterpriseHeroScene() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    const hero = canvas?.closest(".hero");
    if (!canvas || !hero) return;
    const scene = mountEnterpriseScene(canvas, {
      getFrame: () => hero.querySelector(".hero-product .real-product-frame"),
      getCopy: () => hero.querySelector(".hero-copy"),
      onDecision: (d: Omit<Decision, "at">) => window.dispatchEvent(new CustomEvent(EVENT, { detail: { ...d, at: stamp() } })),
    });
    return () => scene.destroy();
  }, []);

  return <canvas ref={ref} className="hero-scene" aria-hidden="true" />;
}

const SEED: Decision[] = [
  { verdict: "ALLOW", engine: "SECOPS", action: "revoke.session oidc-7f3a", reason: "POL-SEC-012", at: "20:41:07" },
  { verdict: "REVIEW", engine: "FINOPS", action: "gpu.quota +40%", reason: "to CFO delegate", at: "20:41:02" },
  { verdict: "BLOCK", engine: "DATAOPS", action: "replicate eu to us", reason: "POL-DAT-002", at: "20:40:55" },
];

// The last three decisions the scene produced, with their reason codes. Demo data.
export function EvidenceLedger() {
  const [rows, setRows] = useState<Decision[]>(SEED);

  useEffect(() => {
    const onDecision = (e: Event) => {
      const d = (e as CustomEvent<Decision>).detail;
      setRows((r) => [d, ...r].slice(0, 3));
    };
    window.addEventListener(EVENT, onDecision);
    return () => window.removeEventListener(EVENT, onDecision);
  }, []);

  return (
    <div className="hero-float-card hero-float-card-bottom hero-ledger" aria-hidden="true">
      <span><i /> EVIDENCE LEDGER · DEMO DATA</span>
      <ol>
        {rows.map((r, i) => (
          <li key={`${r.at}-${r.action}-${i}`}>
            <time>{r.at}</time>
            <b className={`is-${r.verdict.toLowerCase()}`}>{r.verdict}</b>
            <em>{r.engine} · {r.action} · {r.reason}</em>
          </li>
        ))}
      </ol>
    </div>
  );
}
