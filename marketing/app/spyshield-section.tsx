"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { Icon } from "./icons";
import { mountShieldScene } from "./hero-motion";
import { DecryptWord, ScanText } from "./hero-type";

const SPYSHIELD = "https://spyshield.basyrix.com";

const FAMILIES = [
  { name: "Pegasus", who: "NSO Group" },
  { name: "Predator", who: "Intellexa" },
  { name: "KingsPawn", who: "QuaDream" },
  { name: "DevilsTongue", who: "Candiru" },
  { name: "Hermit", who: "RCS Lab" },
  { name: "Helios", who: "Wintego" },
  { name: "Triangulation", who: "APT" },
  { name: "WyrmSpy", who: "APT41" },
  { name: "NoviSpy", who: "State" },
  { name: "EagleMsgSpy", who: "State" },
  { name: "Cellebrite", who: "Forensic" },
  { name: "DarkSword", who: "Surveillanceware" },
  { name: "Coruna", who: "Surveillanceware" },
  { name: "Morpheus", who: "Surveillanceware" },
  { name: "Spyrtacus", who: "Surveillanceware" },
  { name: "ResidentBat", who: "Surveillanceware" },
  { name: "BTMOB", who: "Banking RAT" },
  { name: "Stalkerware", who: "180+ apps" },
];

const FEATURES = [
  { title: "Known spyware", body: "Apps, certificates and traces on the phone checked against 11,000+ indicators from 19 published spyware investigations." },
  { title: "Anti-malware (Pro)", body: "Apps, links and network contacts checked against known-malware databases updated daily: MalwareBazaar, ThreatFox and URLhaus." },
  { title: "Suspicious behaviour", body: "Flags signs that look like spyware even when no published indicator matches: hidden processes, daemon impostors, zero-click crash residue." },
  { title: "Keeps watching", body: "When researchers expose a new campaign, past scans are re-checked automatically and you're alerted." },
  { title: "Private by design", body: "iPhone diagnostics are read in your browser. We never see messages, photos, contacts or location." },
  { title: "Link checker", body: "Paste a suspicious text before you tap. Links are checked against known spyware and malware infrastructure, free." },
];

const SCAN_STEPS = {
  ios: [
    "Reading sysdiagnose on-device…",
    "Parsing shutdown.log for persistence",
    "Checking 214 running processes",
    "Scanning crash reports for exploit residue",
    "Matching 1,549 Pegasus indicators",
    "Matching 18 more spyware families",
    "Checking iOS exploit-chain exposure",
  ],
  android: [
    "Listing installed apps…",
    "Verifying 187 signing certificates",
    "Hashing sideloaded APKs",
    "Inspecting accessibility & admin apps",
    "Matching 1,549 Pegasus indicators",
    "Matching 18 more spyware families",
    "Checking security patch level",
  ],
} as const;

type Platform = keyof typeof SCAN_STEPS;
type Scenario = "clean" | "infected";
type Phase = "idle" | "scanning" | "done";

const REDUCED_QUERY = "(prefers-reduced-motion: reduce)";
function subscribeReduced(cb: () => void) {
  const mq = window.matchMedia(REDUCED_QUERY);
  mq.addEventListener("change", cb);
  return () => mq.removeEventListener("change", cb);
}

function useReducedMotion() {
  return useSyncExternalStore(subscribeReduced, () => window.matchMedia(REDUCED_QUERY).matches, () => false);
}

function ScanDemo({ indicators }: { indicators: number }) {
  const [platform, setPlatform] = useState<Platform>("ios");
  const [scenario, setScenario] = useState<Scenario>("infected");
  const [phase, setPhase] = useState<Phase>("idle");
  const [progress, setProgress] = useState(0);
  const reduced = useReducedMotion();
  const raf = useRef(0);
  const root = useRef<HTMLDivElement>(null);
  const started = useRef(false);
  const sceneCanvas = useRef<HTMLCanvasElement>(null);
  const phoneRef = useRef<HTMLDivElement>(null);
  const scene = useRef<ReturnType<typeof mountShieldScene> | null>(null);

  // The canvas behind the phone tells the same story as the scan: the spyware "eye" watches,
  // the sweep follows real scan progress, and on the verdict it re-forms as the Basyrix shield.
  useEffect(() => {
    const canvas = sceneCanvas.current;
    if (!canvas) return;
    const s = mountShieldScene(canvas, () => phoneRef.current);
    scene.current = s;
    return () => { s.destroy(); scene.current = null; };
  }, []);

  const run = useCallback(() => {
    cancelAnimationFrame(raf.current);
    setPhase("scanning");
    if (reduced) {
      setProgress(1);
      setPhase("done");
      return;
    }
    const duration = 4200;
    const t0 = performance.now();
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / duration);
      setProgress(p);
      if (p < 1) raf.current = requestAnimationFrame(tick);
      else setPhase("done");
    };
    raf.current = requestAnimationFrame(tick);
  }, [reduced]);

  // Auto-play the first time the phone scrolls into view.
  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const io = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting && !started.current) {
          started.current = true;
          run();
        }
      },
      { threshold: 0.45 },
    );
    io.observe(el);
    return () => {
      io.disconnect();
      cancelAnimationFrame(raf.current);
    };
  }, [run]);

  const restart = (p: Platform = platform, s: Scenario = scenario) => {
    setPlatform(p);
    setScenario(s);
    run();
  };

  const steps = SCAN_STEPS[platform];
  const stepIndex = Math.min(steps.length - 1, Math.floor(progress * steps.length));
  const checked = Math.round(progress * indicators);
  const infected = scenario === "infected";

  useEffect(() => {
    scene.current?.setScan(phase, progress, scenario);
  }, [phase, progress, scenario]);

  return (
    <div className="ss-demo" ref={root}>
      <canvas ref={sceneCanvas} className="ss-scene" aria-hidden="true" />
      <div className="ss-demo-controls" role="group" aria-label="Scan demo options">
        <div className="ss-seg">
          <button type="button" aria-pressed={platform === "ios"} onClick={() => restart("ios")}>iPhone</button>
          <button type="button" aria-pressed={platform === "android"} onClick={() => restart("android")}>Android</button>
        </div>
        <div className="ss-seg">
          <button type="button" aria-pressed={scenario === "infected"} onClick={() => restart(platform, "infected")}>Infected</button>
          <button type="button" aria-pressed={scenario === "clean"} onClick={() => restart(platform, "clean")}>Clean</button>
        </div>
      </div>

      <div ref={phoneRef} className={`ss-phone ss-phase-${phase} ${phase === "done" ? (infected ? "ss-bad" : "ss-good") : ""}`}>
        <div className="ss-phone-notch" aria-hidden="true" />
        <div className="ss-phone-screen" aria-live="polite">
          <div className="ss-phone-top">
            <img src="/basyrix-logo.png" alt="" width={16} height={18} />
            <b>Basyrix Shield</b>
            <span>{platform === "ios" ? "iPhone 15 · iOS 17.4" : "Pixel 8 · Android 14"}</span>
          </div>

          <div className="ss-radar" aria-hidden="true">
            <i className="ss-ring ss-ring-1" />
            <i className="ss-ring ss-ring-2" />
            <i className="ss-ring ss-ring-3" />
            {phase === "scanning" && <i className="ss-sweep" />}
            {phase === "done" && infected && (
              <>
                <i className="ss-blip" style={{ left: "64%", top: "30%" }} />
                <i className="ss-blip" style={{ left: "30%", top: "62%", animationDelay: ".4s" }} />
              </>
            )}
            <img className="ss-radar-emblem" src="/basyrix-logo.png" alt="" />
          </div>

          {phase !== "done" ? (
            <div className="ss-scan-body">
              <div className="ss-progress"><i style={{ width: `${progress * 100}%` }} /></div>
              <div className="ss-count"><b>{checked.toLocaleString()}</b> / {indicators.toLocaleString()} indicators</div>
              <ul className="ss-steps">
                {steps.map((s, i) => (
                  <li key={s} className={phase === "idle" ? "" : i < stepIndex ? "ss-done" : i === stepIndex ? "ss-now" : ""}>{s}</li>
                ))}
              </ul>
              {phase === "idle" && <button type="button" className="ss-run" onClick={() => run()}>Run demo scan</button>}
            </div>
          ) : (
            <div className="ss-result">
              <div className="ss-verdict">
                <span className="ss-verdict-icon" aria-hidden="true"><Icon name={infected ? "warning" : "check"} /></span>
                <div>
                  <small>{infected ? "VERDICT · COMPROMISED" : "VERDICT · CLEAN"}</small>
                  <strong>{infected ? "Pegasus indicators found" : "No known spyware found"}</strong>
                </div>
              </div>
              {infected ? (
                <ul className="ss-findings">
                  <li><em>CRITICAL</em> Pegasus · NSO Group <span>{platform === "ios" ? "process fservernetd" : "domain weather4free.com"}</span></li>
                  <li><em>HIGH</em> Hidden process stalled restart <span>/private/var/db/…</span></li>
                  <li className="ss-help">Don&rsquo;t reset the phone. Free help: Access Now Helpline</li>
                </ul>
              ) : (
                <ul className="ss-findings">
                  <li><em className="ss-ok">OK</em> Known indicators <span>no match</span></li>
                  <li><em className="ss-ok">OK</em> Behaviour checks <span>nothing suspicious</span></li>
                  <li><em className="ss-ok">OK</em> Exploit exposure <span>patched</span></li>
                </ul>
              )}
              <button type="button" className="ss-run ss-run-ghost" onClick={() => run()}>Scan again <Icon name="refresh" /></button>
            </div>
          )}
        </div>
      </div>
      <p className="ss-demo-note">Interactive demo with sample data. Real scans run at spyshield.basyrix.com.</p>
    </div>
  );
}

type LinkResult = { verdict: string; summary: string; findings: { title: string; severity: string; locked?: boolean; operator?: string }[] };

function LinkChecker() {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<LinkResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const check = async (value = text) => {
    if (!value.trim()) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch(`${SPYSHIELD}/spyshield/public/check-link`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text: value }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body?.detail ?? "Check failed");
      setResult(body);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Check failed");
    } finally {
      setBusy(false);
    }
  };

  const tone = result?.verdict === "compromised" ? "bad" : result?.verdict === "suspicious" || result?.verdict === "at_risk" ? "warn" : "good";

  return (
    <div className="ss-link" id="link-check" data-reveal>
      <div className="ss-link-head">
        <span className="ss-live"><i /> Live</span>
        <h3>Got a strange link? Check it now.</h3>
        <p>Pegasus and Predator infections have started with a single tap. Paste the message, and it&rsquo;s checked against known spyware and malware infrastructure.</p>
      </div>
      <form className="ss-link-form" onSubmit={(e) => { e.preventDefault(); check(); }}>
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste a link or the whole message…" aria-label="Link or message to check" />
        <button type="submit" disabled={busy}>{busy ? "Checking…" : "Check"}</button>
      </form>
      <div className="ss-link-try">
        Try: <button type="button" onClick={() => { const v = "Your parcel is held: https://weather4free.com/track"; setText(v); check(v); }}>a known Pegasus link</button>
        <button type="button" onClick={() => { const v = "https://www.bbc.co.uk/news"; setText(v); check(v); }}>a normal link</button>
      </div>
      {error && <div className="ss-link-out ss-warn">{error}</div>}
      {result && (
        <div className={`ss-link-out ss-${tone}`}>
          <strong>{result.verdict === "compromised" ? "Spyware link. Do not open it." : result.verdict === "clean" ? "No known spyware behind this link." : "This link has warning signs."}</strong>
          <span>{result.findings[0] ? `${result.findings[0].title}${result.findings[0].operator ? ` · ${result.findings[0].operator}` : ""}` : result.summary}</span>
        </div>
      )}
      <ul className="ss-link-foot">
        <li><b>01</b> Paste a link, or the whole message it came in</li>
        <li><b>02</b> Checked against known spyware and malware domains, links and lure patterns</li>
        <li><b>03</b> Verdict in about a second. What you paste isn&rsquo;t stored.</li>
      </ul>
    </div>
  );
}

function FeatureCard({ title, body, i }: { title: string; body: string; i: number }) {
  return (
    <article className="ss-card" data-reveal>
      <span className="ss-card-index" aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
      <h3>{title}</h3>
      <p>{body}</p>
    </article>
  );
}

type SectionProps = {
  /** On the home page the section is the page hero: h1 heading, tighter top spacing. */
  hero?: boolean;
  afterMarquee?: ReactNode;
  afterFeatures?: ReactNode;
};

export default function SpyShieldSection({ hero = false, afterMarquee, afterFeatures }: SectionProps) {
  const [indicators, setIndicators] = useState(11530);
  const [malware, setMalware] = useState(0);

  useEffect(() => {
    fetch(`${SPYSHIELD}/spyshield/public/status`)
      .then((r) => (r.ok ? r.json() : null))
      .then((s) => {
        if (s?.indicators) setIndicators(s.indicators);
        if (s?.malware_indicators) setMalware(s.malware_indicators);
      })
      .catch(() => {});
  }, []);

  return (
    <section className={`ss-section${hero ? " ss-is-hero" : ""}`} id="spyshield" aria-labelledby="spyshield-heading">
      <div className="ss-hero">
        <div className="ss-copy" data-reveal>
          {hero ? (
            <h1 id="spyshield-heading" className="ss-title" aria-label="Is someone watching your phone?"><ScanText text="Is someone" delay={250} /> <DecryptWord words={["reading", "tracking", "recording", "watching"]} delay={2100} /><br /><em><ScanText text="your phone?" delay={650} /></em></h1>
          ) : (
            <h2 id="spyshield-heading" className="ss-title">Is someone watching<br /><em>your phone?</em></h2>
          )}
          <p className="ss-lede">
            Basyrix Shield checks iPhones and Android phones for known indicators and
            suspicious behaviour linked to Pegasus, Predator, stalkerware and other
            spyware, and Pro adds anti-malware. The Pegasus check is free, for everyone.
          </p>
          <div className="hero-actions">
            <a className="button button-primary" href={SPYSHIELD}>Check my phone free <span><Icon name="arrow-right" /></span></a>
            <a className="button button-secondary" href={`${SPYSHIELD}/downloads/spyshield.apk`}>Get the Android app <span><Icon name="arrow-down" /></span></a>
          </div>
          <div className="ss-stats">
            <div><b>{indicators.toLocaleString()}</b><span>spyware indicators</span></div>
            {malware > 0 ? (
              <div><b>{malware.toLocaleString()}</b><span>malware indicators</span></div>
            ) : (
              <div><b>19</b><span>spyware families</span></div>
            )}
            <div><b>0</b><span>messages or photos read</span></div>
          </div>
          <p className="ss-sources">Evidence from Amnesty International, Citizen Lab, Kaspersky, Google and Lookout.</p>
        </div>
        <ScanDemo indicators={indicators} />
      </div>

      <div className="ss-marquee" aria-label="Spyware families Basyrix Shield detects">
        <div className="ss-marquee-track">
          {[...FAMILIES, ...FAMILIES].map((f, i) => (
            <span key={`${f.name}-${i}`} aria-hidden={i >= FAMILIES.length}><b>{f.name}</b><small>{f.who}</small></span>
          ))}
        </div>
      </div>

      {afterMarquee}

      <div className="ss-grid" id="features">
        {FEATURES.map((f, i) => <FeatureCard key={f.title} {...f} i={i} />)}
      </div>

      {afterFeatures}

      <div className="ss-bottom">
        <LinkChecker />
        <div className="ss-plans" id="pricing" data-reveal>
          <div className="ss-plan">
            <small>Free</small>
            <b>Spyware check</b>
            <p>Pegasus check for known indicators and suspicious behaviour, security-update warnings, spyware and malware link checking, alerts if anything else turns up.</p>
          </div>
          <div className="ss-plan ss-plan-hot">
            <small>Pro</small>
            <b>Anti-malware</b>
            <p>Known-malware checks for apps, links and network contacts, all 19 spyware families, suspicious-behaviour checks, full evidence and removal steps, automatic re-checks.</p>
          </div>
          <div className="ss-plan">
            <small>Family · coming soon</small>
            <b>Every device at home</b>
            <p>Parental controls, detection and response on every family device, and the Basyrix Shield Tag: an LTE GPS coin for anyone who might wander.</p>
            <a className="text-link" href="#coming-soon">What&apos;s coming <span><Icon name="arrow-right" /></span></a>
          </div>
          <Link className="ss-biz-link" href="/enterprise#mobile-security">
            <span>Protecting a company&apos;s phones?</span> <b>Basyrix Shield for Business</b> <i><Icon name="arrow-right" /></i>
          </Link>
        </div>
      </div>
    </section>
  );
}
