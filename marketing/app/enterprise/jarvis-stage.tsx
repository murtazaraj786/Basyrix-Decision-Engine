"use client";

import { useEffect, useRef, useState } from "react";
import { mountJarvisScene } from "../hero-motion";
import { Icon } from "../icons";

// Enterprise hero stage: the Decision Engine working a real request across connected tools.
// The finished first scenario is in the server HTML (visible on first paint); after that the
// scenarios play in turn. Reduced motion keeps that first finished state.

type ToolId = "entra" | "defender" | "sentinel" | "intune" | "dynamics" | "salesforce" | "workday" | "sap" | "sage";
type Tool = { id: ToolId; name: string; mark: string; native: boolean; logo?: string };

// `native` is true only where Basyrix has its own connector in this repo. The others are
// reached through the customer's automation (Power Automate, n8n). To show an official logo,
// add the vendor's approved file under public/integrations/ and set `logo` to its path,
// following that vendor's brand guidelines.
const TOOLS: Tool[] = [
  { id: "entra", name: "Entra ID", mark: "EN", native: true },
  { id: "defender", name: "Defender", mark: "DF", native: true },
  { id: "sentinel", name: "Sentinel", mark: "SN", native: true },
  { id: "intune", name: "Intune", mark: "IN", native: true },
  { id: "dynamics", name: "Dynamics 365", mark: "D365", native: false },
  { id: "salesforce", name: "Salesforce", mark: "SF", native: false },
  { id: "workday", name: "Workday", mark: "WD", native: false },
  { id: "sap", name: "SAP", mark: "SAP", native: false },
  { id: "sage", name: "Sage", mark: "SG", native: false },
];

type Verdict = "allow" | "review" | "block";
type Scenario = { tools: ToolId[]; ask: string; steps: string[]; answer: string; verdict: Verdict; label: string };

const SCENARIOS: Scenario[] = [
  {
    tools: ["entra", "defender", "intune", "sentinel"],
    ask: "Impossible travel on the CFO's account: London, then Lagos 20 minutes later. Handle it.",
    steps: ["Reading sign-in risk in Entra ID", "Checking the laptop in Defender", "Confirming compliance in Intune", "POL-SEC-007 allows containment"],
    answer: "Sessions revoked in Entra ID and the laptop isolated in Defender. Incident opened in Sentinel with the evidence attached. The CFO has been asked to re-verify.",
    verdict: "allow", label: "Contained",
  },
  {
    tools: ["workday", "entra", "salesforce", "sap"],
    ask: "Workday shows Priya left today. Make sure she can't get back in.",
    steps: ["Leaver event received from Workday", "Disabling the account in Entra ID", "Removing Salesforce and SAP access", "Evidence sealed for audit"],
    answer: "Done. Entra ID account disabled, Salesforce licence reclaimed and SAP roles removed. Her manager has the handover checklist.",
    verdict: "allow", label: "Access removed",
  },
  {
    tools: ["sage", "sap", "dynamics"],
    ask: "A supplier's bank details changed in Sage an hour before the £48,000 payment run.",
    steps: ["Comparing supplier records in Sage and SAP", "Checking order history in Dynamics 365", "POL-FIN-004 needs a second approver", "Routing to the finance controller"],
    answer: "Payment held. The change came from an unverified email, so the finance controller approves it before the run goes out.",
    verdict: "review", label: "Held for approval",
  },
  {
    tools: ["salesforce", "defender", "entra", "sentinel"],
    ask: "Someone exported 12,000 Salesforce contacts at 2am. Is that normal?",
    steps: ["Comparing with the user's normal activity", "Device signal from Defender", "POL-DAT-002 blocks bulk export", "Raising it in Sentinel"],
    answer: "Not normal. Export blocked, session revoked in Entra ID, and the incident is in Sentinel for the SOC to review.",
    verdict: "block", label: "Blocked",
  },
];

const REDUCED = "(prefers-reduced-motion: reduce)";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
type Mode = "idle" | "typing" | "thinking" | "done";

export function JarvisStage() {
  const stage = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const core = useRef<HTMLDivElement>(null);
  const tileEls = useRef<Partial<Record<ToolId, HTMLLIElement | null>>>({});
  const [idx, setIdx] = useState(0);
  const [ask, setAsk] = useState(SCENARIOS[0].ask);
  const [steps, setSteps] = useState(SCENARIOS[0].steps.length);
  const [answer, setAnswer] = useState(SCENARIOS[0].answer);
  const [mode, setMode] = useState<Mode>("done");
  const live = useRef({ mode: "done" as Mode, idx: 0 });
  const sc = SCENARIOS[idx];

  useEffect(() => { live.current = { mode, idx }; }, [mode, idx]);

  // Neural core and data beams (canvas).
  useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const scene = mountJarvisScene(c, () => {
      const s = SCENARIOS[live.current.idx];
      return {
        core: core.current,
        mode: live.current.mode,
        targets: TOOLS.flatMap((t) => {
          const el = tileEls.current[t.id];
          return el ? [{ id: t.id, el, active: s.tools.includes(t.id) && live.current.mode !== "idle", tone: s.verdict }] : [];
        }),
      };
    });
    return () => scene.destroy();
  }, []);

  // Scenario timeline: type the request, work through the steps, type the answer.
  useEffect(() => {
    const el = stage.current;
    if (!el || window.matchMedia(REDUCED).matches) return;
    let alive = true, started = false;
    const play = async () => {
      await sleep(2600);
      for (let k = 1; alive; k++) {
        const i = k % SCENARIOS.length, s = SCENARIOS[i];
        setIdx(i); setSteps(0); setAnswer(""); setAsk(""); setMode("typing");
        for (let c = 1; c <= s.ask.length; c++) { if (!alive) return; setAsk(s.ask.slice(0, c)); await sleep(22); }
        setMode("thinking");
        for (let st = 1; st <= s.steps.length; st++) { await sleep(700); if (!alive) return; setSteps(st); }
        await sleep(350);
        for (let c = 1; c <= s.answer.length; c++) { if (!alive) return; setAnswer(s.answer.slice(0, c)); await sleep(12); }
        setMode("done");
        await sleep(4200);
      }
    };
    const io = new IntersectionObserver(([e]) => { if (e.isIntersecting && !started) { started = true; play().catch(() => {}); } }, { threshold: 0.3 });
    io.observe(el);
    return () => { alive = false; io.disconnect(); };
  }, []);

  return (
    <div className="jv-stage" ref={stage}>
      <canvas ref={canvas} className="jv-canvas" aria-hidden="true" />
      <div className="jv-core" ref={core} aria-hidden="true" />
      <ul className="jv-tools" aria-label="Tools Basyrix works across">
        {TOOLS.map((t, i) => (
          <li
            key={t.id}
            ref={(el) => { tileEls.current[t.id] = el; }}
            className={`jv-tool jv-tool-${i + 1}${sc.tools.includes(t.id) && mode !== "idle" ? " is-active" : ""}`}
            style={{ animationDelay: `${0.25 + i * 0.07}s` }}
          >
            {/* Official logos are optional static assets; see the TOOLS note above. */}
            {/* eslint-disable-next-line @next/next/no-img-element */}
            {t.logo ? <img src={t.logo} alt="" width={24} height={24} /> : <span className="jv-mark" aria-hidden="true">{t.mark}</span>}
            <b>{t.name}</b>
            <small>{t.native ? "Native" : "Via automation"}</small>
          </li>
        ))}
      </ul>
      <div className="jv-chat" aria-label="Example: the Decision Engine handling a request (demo)">
        <p className="jv-msg jv-user">{ask}{mode === "typing" ? <i className="type-caret" aria-hidden="true" /> : null}</p>
        <ol className="jv-steps">
          {sc.steps.map((s, n) => {
            const state = n < steps ? "done" : n === steps && mode === "thinking" ? "run" : "wait";
            return (
              <li key={s} className={`is-${state}`}>
                <span aria-hidden="true">{state === "run" ? <i className="hero-agent-spin" /> : state === "done" ? <Icon name="check" /> : <i className="hero-agent-dot" />}</span>
                {state === "wait" ? null : s}
              </li>
            );
          })}
        </ol>
        {answer ? (
          <div className={`jv-msg jv-agent is-${sc.verdict}`}>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <span className="jv-agent-head"><img src="/basyrix-logo.png" alt="" width={14} height={16} /> Basyrix <em>{mode === "done" ? sc.label : "Working"}</em></span>
            <p>{answer}{mode !== "done" ? <i className="type-caret" aria-hidden="true" /> : null}</p>
          </div>
        ) : null}
      </div>
      <p className="jv-note">Example scenarios with demo data.</p>
    </div>
  );
}
