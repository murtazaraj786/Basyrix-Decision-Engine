"use client";

import Link from "next/link";
import { useState } from "react";
import { Logo, MotionController } from "../site-chrome";
import { Icon } from "../icons";
import { ProductVideo, type ProductClip } from "../product-video";
import { EnterpriseHeroScene, EvidenceLedger } from "./hero-scene";
import { AgentPrompt, DecryptWord, ScanText } from "../hero-type";

const engines = [
  { name: "SecOps", mark: "S", status: "Live" },
  { name: "FinOps", mark: "F", status: "Preview" },
  { name: "DataOps", mark: "D", status: "Preview" },
  { name: "GovernanceOps", mark: "G", status: "Preview" },
];

const signals = [
  "Identity events",
  "Cloud telemetry",
  "Financial data",
  "Data quality",
  "Policy updates",
];

const cinematicScenes = [
  {
    index: "01",
    verb: "Signal",
    title: "Ingested.",
    body: "Identity, cloud, threat, financial and data signals enter one operational context.",
    clip: "secops-monitor" as ProductClip,
    alt: "Live Basyrix SecOps map displaying active security signals",
    meta: "Live telemetry",
  },
  {
    index: "02",
    verb: "Policy",
    title: "Evaluated.",
    body: "Controls, risk tolerance and delegated authority shape the next permitted action.",
    clip: "policy-council" as ProductClip,
    alt: "Live Basyrix Policy Council displaying an explainable decision",
    meta: "Explainable policy",
  },
  {
    index: "03",
    verb: "Action",
    title: "Governed.",
    body: "Automation moves at machine speed while material decisions stay inside accountable limits.",
    clip: "hyper-automation" as ProductClip,
    alt: "Live Basyrix Hyper-Automation governed workflow",
    meta: "Controlled execution",
  },
  {
    index: "04",
    verb: "Evidence",
    title: "Preserved.",
    body: "Every input, reason, authority and outcome remains legible after the decision is complete.",
    clip: "decision-fabric" as ProductClip,
    alt: "Live Basyrix Decision Fabric displaying the evaluation pipeline",
    meta: "Verifiable audit",
  },
];

function CinematicSequence() {
  return (
    <section
      className="cinematic-sequence"
      data-scene="0"
      aria-labelledby="cinematic-heading"
    >
      <div className="cinematic-sticky">
        <div className="cinematic-atmosphere" aria-hidden="true">
          <i /><i /><i />
        </div>
        <div className="cinematic-topline">
          <span>BASYRIX / DECISION INFRASTRUCTURE</span>
          <b>Four moments. One accountable chain.</b>
        </div>
        <div className="cinematic-stage">
          <div className="cinematic-copy">
            <p className="cinematic-kicker">From raw event to defensible action</p>
            <h2 id="cinematic-heading" className="sr-only">
              The Basyrix decision chain
            </h2>
            <div className="cinematic-frames">
              {cinematicScenes.map((scene, sceneIndex) => (
                <article
                  className="cinematic-frame"
                  data-cinematic-frame={sceneIndex}
                  key={scene.verb}
                >
                  <span>{scene.index}</span>
                  <h3>
                    <b>{scene.verb}</b>
                    <em>{scene.title}</em>
                  </h3>
                  <p>{scene.body}</p>
                </article>
              ))}
            </div>
          </div>
          <div className="cinematic-product" aria-live="polite">
            <div className="cinematic-screen">
              {cinematicScenes.map((scene, sceneIndex) => (
                <ProductVideo
                  data-cinematic-image={sceneIndex}
                  key={scene.clip}
                  name={scene.clip}
                  alt={scene.alt}
                />
              ))}
              <div className="cinematic-scan" aria-hidden="true" />
              <div className="cinematic-corners" aria-hidden="true"><i /><i /><i /><i /></div>
            </div>
            <div className="cinematic-meta">
              {cinematicScenes.map((scene, sceneIndex) => (
                <span data-cinematic-meta={sceneIndex} key={scene.meta}>
                  <i /> {scene.meta}
                </span>
              ))}
              <b>RECORDED FROM THE LIVE PRODUCT</b>
            </div>
          </div>
        </div>
        <div className="cinematic-footer">
          <div className="cinematic-timeline" aria-hidden="true">
            {cinematicScenes.map((scene, sceneIndex) => (
              <i data-cinematic-step={sceneIndex} key={scene.index} />
            ))}
          </div>
          <span>Scroll to direct the sequence</span>
        </div>
      </div>
    </section>
  );
}

function Sparkline({ amber = false }: { amber?: boolean }) {
  return (
    <span className={`sparkline ${amber ? "sparkline-amber" : ""}`} aria-hidden="true">
      <i />
      <i />
      <i />
      <i />
      <i />
      <i />
      <i />
    </span>
  );
}

function DecisionPanel() {
  return (
    <div className="decision-shell" aria-label="Basyrix decision control plane product view">
      <div className="shell-topbar">
        <div>
          <span className="live-dot" />
          <strong>Decision control plane</strong>
          <span className="muted-label">Live</span>
        </div>
        <div className="policy-state">
          <span>Policy decision</span>
          <b>Enforced</b>
        </div>
      </div>

      <div className="metric-grid">
        <article className="metric-card policy-card">
          <span>Policy decision</span>
          <strong><i><Icon name="check" /></i> Enforced</strong>
          <small>All conditions satisfied</small>
        </article>
        <article className="metric-card risk-card">
          <span>Risk score</span>
          <div className="risk-gauge">
            <strong>87</strong>
          </div>
          <small>High risk · review required</small>
        </article>
        <article className="metric-card workflow-card">
          <span>Active workflows</span>
          <div><strong>9</strong><Sparkline /></div>
          <small>Across the SecOps engine</small>
        </article>
      </div>

      <div className="engine-row">
        <span className="engine-label">Decision engines</span>
        <div className="engine-list">
          {engines.map((engine) => (
            <div className="engine-chip" key={engine.name}>
              <i>{engine.mark}</i>
              <span>{engine.name}</span>
              <b className={engine.status === "Live" ? "is-live" : ""} />
            </div>
          ))}
        </div>
      </div>

      <div className="flow-card">
        <div className="flow-heading">
          <span>Signal flow</span>
          <span className="flow-time">Decision completed in 32ms</span>
        </div>
        <div className="flow-layout">
          <div className="signal-stack">
            {signals.map((signal) => <span key={signal}>{signal}<i /></span>)}
          </div>
          <div className="flow-lines" aria-hidden="true">
            <i /><i /><i /><i /><i />
          </div>
          <div className="decision-node">
            <span>Correlation</span>
            <strong>&amp; evaluation</strong>
            <i />
          </div>
          <div className="outcome-stack">
            <span className="allow"><i><Icon name="check" /></i><b>Allow</b><small>Low risk</small></span>
            <span className="review"><i>!</i><b>Review</b><small>High risk</small></span>
            <span className="block"><i>×</i><b>Block</b><small>Policy violation</small></span>
          </div>
        </div>
      </div>

      <div className="health-row">
        <span><small>Engine latency</small><strong>32ms</strong></span>
        <span><small>Policy coverage</small><strong>100%</strong></span>
        <span><small>Workflows</small><strong>9 active</strong></span>
        <span><small>System health</small><strong className="healthy">Operational</strong></span>
      </div>
    </div>
  );
}

function ProcessMap() {
  const stages = [
    {
      number: "01",
      title: "Ingest",
      body: "Bring signals from identity, cloud, security, finance and data systems into one decision context.",
      meta: "Signals",
    },
    {
      number: "02",
      title: "Evaluate",
      body: "Correlate evidence against business policy, risk tolerance and regulatory controls.",
      meta: "Context",
    },
    {
      number: "03",
      title: "Decide",
      body: "Return an explainable allow, review or block decision, with confidence and reason codes.",
      meta: "Policy",
    },
    {
      number: "04",
      title: "Act",
      body: "Trigger the right workflow automatically, or route material decisions to a human authority.",
      meta: "Action",
    },
  ];

  return (
    <div className="process-map">
      {stages.map((stage, index) => (
        <article className="process-stage" key={stage.title}>
          <div className="stage-number">{stage.number}</div>
          <div className="stage-icon" aria-hidden="true"><span>{stage.meta.slice(0, 1)}</span></div>
          <h3>{stage.title}</h3>
          <p>{stage.body}</p>
          <small>{stage.meta}</small>
          {index < stages.length - 1 && <i className="stage-arrow" aria-hidden="true"><Icon name="arrow-right" /></i>}
        </article>
      ))}
    </div>
  );
}

function SecOpsScreen() {
  return (
    <div className="product-screen secops-screen" aria-label="SecOps decision engine interface preview">
      <div className="screen-rail">
        <Logo href="/enterprise#top" />
        <div className="rail-nav">
          <i className="active"><Icon name="canvas" tone="brand" /></i><i><Icon name="signal" tone="brand" /></i><i><Icon name="audit" tone="brand" /></i><i><Icon name="settings" tone="brand" /></i>
        </div>
        <span className="rail-avatar">MR</span>
      </div>
      <div className="screen-main">
        <div className="screen-heading">
          <div><small>SECOPS / OVERVIEW</small><strong>Security decision engine</strong></div>
          <span className="screen-live"><i /> Live telemetry</span>
        </div>
        <div className="screen-metrics">
          <article><small>Open decisions</small><strong>12</strong><em>−18% today</em></article>
          <article><small>Automated actions</small><strong>348</strong><em>96.4% success</em></article>
          <article><small>Mean decision time</small><strong>32ms</strong><em>Within policy</em></article>
        </div>
        <div className="screen-content-grid">
          <div className="threat-graph">
            <div className="widget-title"><span>Threat pressure</span><small>Last 24 hours</small></div>
            <div className="bar-field" aria-hidden="true">
              {[22,31,18,38,44,29,56,47,72,58,87,64,71,52,66,48,76,69,84,58,72,48,61,43].map((height, i) => (
                <i key={i} style={{ height: `${height}%` }} />
              ))}
            </div>
            <div className="graph-labels"><span>00:00</span><span>08:00</span><span>16:00</span><span>Now</span></div>
          </div>
          <div className="decision-queue">
            <div className="widget-title"><span>Decision queue</span><small>3 require authority</small></div>
            <div className="queue-item risk-high">
              <i>87</i><span><b>IOC-matched C2 beacon</b><small>Endpoint · Identity · TI</small></span><em>Review</em>
            </div>
            <div className="queue-item">
              <i>72</i><span><b>Privilege escalation</b><small>Identity · Cloud</small></span><em>Contained</em>
            </div>
            <div className="queue-item">
              <i>61</i><span><b>MFA push bombing</b><small>Identity · Access</small></span><em>Blocked</em>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function CouncilScreen() {
  return (
    <div className="product-screen council-screen" aria-label="Basyrix policy council interface preview">
      <div className="mini-screen-header">
        <div><span className="mini-logo">B</span><strong>Policy council</strong></div>
        <span>Decision <b>#BX-90271</b></span>
      </div>
      <div className="council-layout">
        <aside>
          <small>CONTROL LIBRARY</small>
          <b className="selected">MITRE ATT&amp;CK <span>9</span></b>
          <b>DORA <span>9</span></b>
          <b>NIS2 <span>9</span></b>
          <b>FCA <span>4</span></b>
        </aside>
        <div className="decision-detail">
          <div className="detail-top">
            <div><small>DECISION OUTCOME</small><strong><i><Icon name="check" /></i> Containment approved</strong></div>
            <span>Confidence <b>94%</b></span>
          </div>
          <div className="reason-grid">
            <article><small>Primary signal</small><b>Known malicious infrastructure</b><span>TI match · 0.98 confidence</span></article>
            <article><small>Policy matched</small><b>mitre.t1071</b><span>Application layer protocol</span></article>
            <article><small>Authority</small><b>SecOps auto-response</b><span>Within delegated threshold</span></article>
            <article><small>Regulatory control</small><b>NIS2 Art. 21</b><span>Incident handling</span></article>
          </div>
          <div className="audit-chain">
            <span><i />Signal received<small>10:24:31.082</small></span>
            <span><i />Policy evaluated<small>+18ms</small></span>
            <span><i />Decision signed<small>+32ms</small></span>
          </div>
        </div>
      </div>
    </div>
  );
}

function AutomationScreen() {
  return (
    <div className="product-screen automation-screen" aria-label="Basyrix automation workflow interface preview">
      <div className="mini-screen-header">
        <div><span className="mini-logo">B</span><strong>Automations</strong></div>
        <span className="screen-live"><i /> Workflow active</span>
      </div>
      <div className="automation-canvas">
        <div className="automation-node trigger"><small>TRIGGER</small><b>C2 beacon detected</b><span>secops.event.v1</span></div>
        <div className="automation-path path-one" />
        <div className="automation-node enrich"><small>ENRICH</small><b>Collect evidence</b><span>Identity · Endpoint · TI</span></div>
        <div className="automation-path path-two" />
        <div className="automation-node decide"><small>DECIDE</small><b>Evaluate policy</b><span>9 controls matched</span></div>
        <div className="automation-path path-three" />
        <div className="automation-node contain"><small>ACTION</small><b>Contain endpoint</b><span>Completed · 1.2s</span></div>
        <div className="automation-path path-four" />
        <div className="automation-node evidence"><small>EVIDENCE</small><b>Write audit record</b><span>Signed · immutable</span></div>
      </div>
    </div>
  );
}

function EngineCards() {
  const cards = [
    {
      className: "secops",
      index: "01",
      title: "SecOps",
      status: "Live MVP",
      body: "Turn security telemetry into consistent, explainable containment and response decisions.",
      bullets: ["9 golden-path policies", "MITRE, DORA, NIS2 & FCA mapping", "Human-in-the-loop authority"],
    },
    {
      className: "finops",
      index: "02",
      title: "FinOps",
      status: "In build",
      body: "Continuously decide where workloads and data should run based on cost, risk and performance.",
      bullets: ["Multi-cloud cost signals", "Policy-aware placement", "Budget guardrails"],
    },
    {
      className: "dataops",
      index: "03",
      title: "DataOps",
      status: "Planned",
      body: "Govern data movement, quality and residency without turning every exception into a committee.",
      bullets: ["Data quality decisions", "Residency-aware routing", "Evidence by default"],
    },
    {
      className: "governance",
      index: "04",
      title: "GovernanceOps",
      status: "Planned",
      body: "Translate policy into operational controls that every engine can evaluate the same way.",
      bullets: ["Shared policy language", "Delegated authority", "Continuous control evidence"],
    },
  ];

  return (
    <div className="engine-cards">
      {cards.map((card) => (
        <article className={`engine-card ${card.className}`} key={card.title}>
          <div className="engine-card-top"><span>{card.index}</span><b>{card.status}</b></div>
          <div className="engine-card-mark">{card.title.slice(0, 1)}</div>
          <h3>{card.title}</h3>
          <p>{card.body}</p>
          <ul>{card.bullets.map((bullet) => <li key={bullet}>{bullet}</li>)}</ul>
          <a href="#contact">Explore {card.title} <span><Icon name="external" /></span></a>
        </article>
      ))}
    </div>
  );
}

type ProductCaptureProps = {
  clip: ProductClip;
  title: string;
  href: string;
  alt: string;
  featured?: boolean;
  loop?: boolean;
  onEnded?: () => void;
};

function ProductCapture({
  clip,
  title,
  href,
  alt,
  featured = false,
  loop = true,
  onEnded,
}: ProductCaptureProps) {
  return (
    <a
      className={`real-product-frame${featured ? " is-featured" : ""}`}
      href={href}
      target="_blank"
      rel="noreferrer"
      aria-label={`Open the live ${title} product`}
    >
      <div className="real-screen-chrome">
        <span><i /> Live product</span>
        <b>{title}</b>
        <small>Open live <Icon name="external" /></small>
      </div>
      <div className="real-screen-viewport">
        <ProductVideo name={clip} alt={alt} eager={featured} loop={loop} onEnded={onEnded} />
      </div>
    </a>
  );
}

// The hero frame plays every recorded product in turn: the Decision Engine core, SecOps as the
// SIEM, and Hyper-Automation and Policy Council as the SOAR and AI-governance interfaces.
const HERO_CLIPS: { clip: ProductClip; title: string; role: string; href: string; alt: string }[] = [
  { clip: "decision-fabric", title: "Decision Fabric", role: "Core", href: "https://deceng.basyrix.com/fabric", alt: "The live Basyrix Decision Fabric showing trigger, reason, gate, action and audit stages" },
  { clip: "secops-monitor", title: "SecOps", role: "SIEM", href: "https://secops.basyrix.com/monitor", alt: "The live Basyrix SecOps monitoring map showing plotted indicators and critical events" },
  { clip: "hyper-automation", title: "Hyper-Automation", role: "SOAR", href: "https://auto.basyrix.com/automation", alt: "The live Basyrix Hyper-Automation product showing a governed multi-stage response workflow" },
  { clip: "policy-council", title: "Policy Council", role: "AI governance", href: "https://council.basyrix.com/council", alt: "The live Basyrix Policy Council product showing a governed decision review" },
];

function HeroProduct() {
  const [active, setActive] = useState(0);
  const c = HERO_CLIPS[active];
  return (
    <div className="hero-product" aria-label="Live Basyrix product captures">
      <div className="product-glow" />
      <div className="hero-product-meta">
        <span><i /> Product system online</span>
        <div className="hero-clip-tabs" role="group" aria-label="Choose a product capture">
          {HERO_CLIPS.map((x, i) => (
            <button key={x.clip} type="button" aria-pressed={i === active} onClick={() => setActive(i)}>
              {x.title} <small>{x.role}</small>
            </button>
          ))}
        </div>
      </div>
      <ProductCapture
        featured
        clip={c.clip}
        title={c.title}
        href={c.href}
        alt={c.alt}
        loop={false}
        onEnded={() => setActive((i) => (i + 1) % HERO_CLIPS.length)}
      />
      <AgentPrompt />
      <EvidenceLedger />
    </div>
  );
}

export default function EnterpriseHome() {
  return (
    <main id="top">
      <MotionController />
      <header className="site-header">
        <Logo href="/enterprise#top" />
        <nav className="desktop-nav" aria-label="Main navigation">
          <a href="#platform">Platform</a>
          <a href="#engines">Decision engines</a>
          <a href="#mobile-security">Mobile security</a>
          <a href="#security">Trust</a>
          <a href="#company">Company</a>
        </nav>
        <details className="mobile-menu">
          <summary aria-label="Open navigation">
            <span /><span /><span />
          </summary>
          <nav aria-label="Mobile navigation">
            <a href="#platform"><span>01</span> Platform</a>
            <a href="#engines"><span>02</span> Decision engines</a>
            <a href="#mobile-security"><span>03</span> Mobile security</a>
            <a href="#security"><span>04</span> Trust</a>
            <a href="#company"><span>05</span> Company</a>
            <a href="#contact"><span>06</span> Request access</a>
            <Link href="/"><span>07</span> Basyrix Shield for you</Link>
          </nav>
        </details>
        <a className="nav-cta" href="#contact">Request access <span><Icon name="external" /></span></a>
      </header>

      <section className="hero" aria-labelledby="hero-heading">
        <EnterpriseHeroScene />
        <div className="hero-film-type" aria-hidden="true">
          <span>Signal</span><span>Policy</span><span>Action</span>
        </div>
        <div className="hero-beam" aria-hidden="true" />
        <div className="hero-copy">
          <a className="hero-announce" href="#mobile-security">Basyrix Shield for Business: mobile threat defense for your team <span><Icon name="arrow-right" /></span></a>
          <h1 id="hero-heading" aria-label="Decide faster. Govern everything.">
            <span className="hero-title-line"><i><ScanText text="Decide faster." delay={250} /></i></span>
            <span className="hero-title-line hero-title-line-muted"><i><ScanText text="Govern" delay={700} /> <DecryptWord words={["every alert.", "every agent.", "every cloud.", "every action.", "everything."]} delay={2100} /></i></span>
          </h1>
          <p className="hero-lede">
            The Basyrix Decision Engine sits at the core of your stack. SecOps is your
            custom SIEM, Hyper-Automation and Policy Council are your SOAR and AI
            governance, and every action across SecOps, FinOps, DataOps and
            GovernanceOps comes back explainable and policy-driven.
          </p>
          <div className="hero-actions">
            <a className="button button-primary" href="#platform">Explore the platform <span><Icon name="arrow-right" /></span></a>
            <a className="button button-secondary" href="#engines">View decision engines <span><Icon name="arrow-down" /></span></a>
          </div>
          <div className="hero-proof">
            <span><b>09</b> SecOps workflows</span>
            <span><b>04</b> Decision engines</span>
            <span><b>01</b> Governed control plane</span>
          </div>
        </div>
        <HeroProduct />
      </section>
      <div className="scroll-cue" aria-hidden="true"><span>Scroll to explore</span><i><Icon name="arrow-down" /></i></div>

      <section className="standards-strip" data-reveal aria-label="Standards and control frameworks">
        <span>Built around the controls you already operate</span>
        <div><b>MITRE ATT&amp;CK</b><b>DORA</b><b>NIS2</b><b>FCA</b><b>Multi-cloud</b></div>
      </section>

      <CinematicSequence />

      <section className="category-thesis" aria-labelledby="category-heading">
        <div className="kinetic-rail" aria-hidden="true">
          <div>
            <span>Context</span><i><Icon name="mark" tone="brand" /></i><span>Policy</span><i><Icon name="mark" tone="brand" /></i>
            <span>Authority</span><i><Icon name="mark" tone="brand" /></i><span>Action</span><i><Icon name="mark" tone="brand" /></i>
            <span>Evidence</span><i><Icon name="mark" tone="brand" /></i><span>Context</span><i><Icon name="mark" tone="brand" /></i>
            <span>Policy</span><i><Icon name="mark" tone="brand" /></i><span>Authority</span><i><Icon name="mark" tone="brand" /></i>
            <span>Action</span><i><Icon name="mark" tone="brand" /></i><span>Evidence</span><i><Icon name="mark" tone="brand" /></i>
          </div>
        </div>
        <div className="category-thesis-grid">
          <p className="section-kicker" data-reveal><span>00</span> The category thesis</p>
          <h2 id="category-heading" data-reveal>
            AI makes action cheap.<br />
            <em>Basyrix makes it accountable.</em>
          </h2>
          <p data-reveal>
            Every automated action should answer five questions: what triggered
            it, what policy permitted it, who held authority, what happened
            next, and what evidence remains.
          </p>
        </div>
        <div className="category-principles" data-reveal>
          <article><span>01</span><b>Context before confidence</b><p>Correlate the signals that change the decision, not every signal you can collect.</p></article>
          <article><span>02</span><b>Authority before action</b><p>Make autonomous scope explicit and put material decisions in accountable hands.</p></article>
          <article><span>03</span><b>Evidence after everything</b><p>Leave a legible chain from input to outcome for operators, auditors and customers.</p></article>
        </div>
      </section>

      <section className="section platform-section" id="platform">
        <div className="section-intro" data-reveal>
          <p className="section-kicker"><span>01</span> The platform</p>
          <h2>From signal to decision,<br /><em>without losing control.</em></h2>
          <p>
            Most operations platforms stop at visibility. Basyrix goes further:
            it turns context into a governed decision, then makes the reason,
            authority and evidence visible.
          </p>
        </div>
        <div data-reveal className="reveal-process"><ProcessMap /></div>
        <div className="principle-line" data-reveal>
          <p><span>One control plane</span> Shared policies, evidence and authority across every operational engine.</p>
          <p><span>Any cloud</span> Designed for hybrid, multi-cloud and partner-delivered services from day one.</p>
          <p><span>Human authority</span> Automation moves fast; material decisions still stop in the right hands.</p>
        </div>
      </section>

      <section className="section product-section" id="engines">
        <div className="section-intro section-intro-split" data-reveal>
          <div>
            <p className="section-kicker"><span>02</span> The product</p>
            <h2>See every decision.<br /><em>Understand every action.</em></h2>
          </div>
          <p>
            Basyrix gives operators one legible view across live decisions,
            policy rationale, control coverage and automated action.
          </p>
        </div>

        <div className="capture-note" data-reveal>
          <span><i /> Authentic product captures</span>
          <p>Recorded from the Basyrix products with demo data on 6 October 2026. Select any screen to open the product itself.</p>
        </div>
        <div className="real-product-gallery">
          <div className="real-product-item real-product-item-wide" data-reveal>
            <div className="showcase-label">
              <span>Product view 01</span>
              <b>Hyper-Automation</b>
              <small>Governed workflow</small>
            </div>
            <ProductCapture
              featured
              clip="hyper-automation"
              title="Hyper-Automation"
              href="https://auto.basyrix.com/automation"
              alt="The live Basyrix Hyper-Automation product showing a governed multi-stage response workflow"
            />
          </div>
          <div className="real-product-grid">
            <div className="real-product-item" data-reveal>
              <div className="showcase-label">
                <span>Product view 02</span>
                <b>SecOps Map</b>
              </div>
              <ProductCapture
                clip="secops-monitor"
                title="SecOps Map"
                href="https://secops.basyrix.com/monitor"
                alt="The live Basyrix SecOps monitoring map showing plotted indicators and critical events"
              />
            </div>
            <div className="real-product-item" data-reveal>
              <div className="showcase-label">
                <span>Product view 03</span>
                <b>Policy Council</b>
              </div>
              <ProductCapture
                clip="policy-council"
                title="Policy Council"
                href="https://council.basyrix.com/council"
                alt="The live Basyrix Policy Council product showing a governed decision review"
              />
            </div>
            <div className="real-product-item" data-reveal>
              <div className="showcase-label">
                <span>Product view 04</span>
                <b>Decision Fabric</b>
              </div>
              <ProductCapture
                clip="decision-fabric"
                title="Decision Fabric"
                href="https://deceng.basyrix.com/fabric"
                alt="The live Basyrix Decision Fabric product showing its five-stage evaluation pipeline"
              />
            </div>
          </div>
        </div>
      </section>

      <section className="section engine-section">
        <div className="section-intro section-intro-split" data-reveal>
          <div>
            <p className="section-kicker"><span>03</span> Decision engines</p>
            <h2>One policy layer.<br /><em>Four operational engines.</em></h2>
          </div>
          <p>
            Start where decision pressure is highest. Expand without rebuilding
            governance, evidence or authority for every new domain.
          </p>
        </div>
        <div data-reveal className="reveal-engines"><EngineCards /></div>
      </section>

      <section className="section ent-shield" id="mobile-security" aria-labelledby="ent-shield-heading">
        <div className="section-intro section-intro-split" data-reveal>
          <div>
            <p className="section-kicker"><span><Icon name="mark" tone="brand" /></span> Basyrix Shield for Business</p>
            <h2 id="ent-shield-heading">Mobile threat defense<br /><em>for the people you can&apos;t lose.</em></h2>
          </div>
          <p>
            Executives, legal teams and staff in high-risk regions are prime targets for mercenary
            spyware and mobile malware. Basyrix Shield for Business checks their phones for known
            indicators and suspicious behaviour, and routes every detection into the same governed
            decision flow as the rest of your security operations.
          </p>
        </div>
        <div className="ent-shield-capture" data-reveal>
          <ProductCapture
            clip="godseye"
            title="God's Eye"
            href="https://spyshield.basyrix.com/spyshield-godseye?demo"
            alt="Basyrix Shield God's Eye: a live globe of spyware detections across a phone fleet, with family breakdown and detection feed"
          />
        </div>
        <div className="ent-shield-grid">
          {[
            { live: true, tag: "Fleet", title: "Enrol company phones", body: "One enrolment code per team. Phones scan with the Basyrix Shield app and report into your tenant, with spyware and anti-malware checks on every scan." },
            { live: true, tag: "Integrations", title: "SecOps and webhooks", body: "Compromised and suspicious phones land in the Basyrix SecOps situation queue, and in your SIEM or SOAR through signed webhooks." },
            { live: true, tag: "Visibility", title: "God's Eye", body: "A live map of where spyware and malware are being found across your fleet, with re-checks when new indicators are published." },
            { live: false, tag: "Endpoint", title: "EDR", body: "Detection and response for phones and laptops: continuous monitoring and automated containment, governed by Basyrix decision policies." },
          ].map((c) => (
            <article key={c.title} className={c.live ? "sh-product is-live" : "sh-product"} data-reveal>
              <span className={c.live ? "sh-status is-live" : "sh-status"}><i />{c.live ? "Available now" : "Coming soon"}</span>
              <small>{c.tag}</small>
              <h3>{c.title}</h3>
              <p>{c.body}</p>
            </article>
          ))}
        </div>
        <div className="hero-actions ent-shield-actions" data-reveal>
          <a className="button button-primary" href="mailto:hello@basyrix.com?subject=Basyrix%20Shield%20for%20Business">Talk to us about your fleet <span><Icon name="arrow-right" /></span></a>
          <a className="button button-secondary" href="https://spyshield.basyrix.com/spyshield-godseye?demo">See the God&apos;s Eye demo <span><Icon name="external" /></span></a>
        </div>
      </section>

      <section className="proof-section" aria-label="Basyrix current build progress">
        <div className="proof-copy" data-reveal>
          <p className="section-kicker"><span>04</span> Built, not imagined</p>
          <h2>The SecOps golden path<br />is already taking shape.</h2>
          <p>
            Basyrix is in active product development. The first engine already
            covers the security decisions teams face every day, from suspicious
            authentication to data exfiltration and command-and-control.
          </p>
          <a className="text-link" href="#contact">Join the design partner programme <span><Icon name="arrow-right" /></span></a>
        </div>
        <div className="proof-stats" data-reveal>
          <article><strong>9</strong><span>Policies</span><small>Each mapped to a specific high-value SecOps decision.</small></article>
          <article><strong>9</strong><span>Workflows</span><small>From MFA push bombing to IOC-matched C2 containment.</small></article>
          <article><strong>4</strong><span>Frameworks</span><small>MITRE ATT&amp;CK, DORA, NIS2 and FCA control context.</small></article>
          <article><strong>1</strong><span>Decision model</span><small>Allow, review or block, with evidence and authority attached.</small></article>
        </div>
      </section>

      <section className="section trust-section" id="security">
        <div className="trust-grid">
          <div className="trust-copy" data-reveal>
            <p className="section-kicker"><span>05</span> Trust by design</p>
            <h2>Automation should never become a black box.</h2>
            <p>
              Every Basyrix decision is designed to carry its inputs, matched
              policy, authority, outcome and action trail. Speed is useful.
              Defensible speed is transformative.
            </p>
          </div>
          <div className="evidence-card" data-reveal>
            <div className="evidence-top"><span>DECISION EVIDENCE</span><b>BX-2026-000941</b></div>
            <div className="evidence-verdict"><i><Icon name="check" /></i><div><small>FINAL OUTCOME</small><strong>Contain &amp; escalate</strong></div><em>94% confidence</em></div>
            <dl>
              <div><dt>Signal</dt><dd>IOC-matched C2 beacon</dd></div>
              <div><dt>Policy</dt><dd>mitre.t1071 / nis2.art21</dd></div>
              <div><dt>Authority</dt><dd>SecOps delegated response</dd></div>
              <div><dt>Action</dt><dd>Endpoint contained · Case opened</dd></div>
            </dl>
            <div className="evidence-signature"><span><Icon name="check" /> Evidence chain verified</span><code>sha256: 2f6a…91bc</code></div>
          </div>
        </div>
        <div className="trust-pillars" data-reveal>
          <article><span>01</span><h3>Explainable by default</h3><p>Reason codes and matched controls travel with the decision, not in a separate report.</p></article>
          <article><span>02</span><h3>Authority-aware</h3><p>Define exactly what can run automatically and what requires accountable approval.</p></article>
          <article><span>03</span><h3>Tenant-conscious</h3><p>Designed around isolated identities, sessions, policies and evidence for service delivery.</p></article>
          <article><span>04</span><h3>API-first</h3><p>Use Basyrix as the decision layer behind your existing portals, tooling and workflows.</p></article>
        </div>
      </section>

      <section className="company-section" id="company">
        <div className="company-grid" data-reveal>
          <div>
            <p className="section-kicker"><span>06</span> Why Basyrix</p>
            <h2>Operational complexity<br />needs a decision layer.</h2>
          </div>
          <div className="company-copy">
            <p>
              Teams do not need another pane of glass. They need a trusted way
              to turn many systems, competing constraints and growing
              regulation into the next right action.
            </p>
            <p>
              Basyrix is being built for operators, service providers and
              platform teams that need to act across organisational and cloud
              boundaries, without giving up control.
            </p>
          </div>
        </div>
      </section>

      <section className="cta-section" id="contact">
        <div className="cta-orbit" aria-hidden="true"><i /><i /><i /></div>
        <div className="cta-content" data-reveal>
          <p className="section-kicker"><span>07</span> Build with us</p>
          <h2>Help define the next<br />operating layer.</h2>
          <p>
            We are speaking with founding design partners who want to shape
            explainable, governed decision infrastructure from the ground up.
          </p>
          <div className="hero-actions">
            <a className="button button-primary" href="mailto:hello@basyrix.com?subject=Basyrix%20design%20partner">Become a design partner <span><Icon name="arrow-right" /></span></a>
            <a className="button button-secondary" href="mailto:hello@basyrix.com?subject=Basyrix%20product%20demo">Request a product walkthrough <span><Icon name="external" /></span></a>
          </div>
        </div>
      </section>

      <footer className="site-footer">
        <div>
          <Logo href="/enterprise#top" />
          <p>AI-native decision infrastructure for the operations that matter.</p>
        </div>
        <div className="footer-links">
          <span><b>Platform</b><a href="#platform">How it works</a><a href="#engines">Decision engines</a><a href="#security">Trust &amp; security</a></span>
          <span><b>Mobile security</b><a href="#mobile-security">Basyrix Shield for Business</a><a href="https://spyshield.basyrix.com/spyshield-godseye?demo">God&apos;s Eye demo</a><Link href="/">Basyrix Shield for you</Link></span>
          <span><b>Engines</b><a href="#engines">SecOps</a><a href="#engines">FinOps</a><a href="#engines">DataOps</a><a href="#engines">GovernanceOps</a></span>
          <span><b>Company</b><a href="#company">Our thesis</a><a href="#contact">Design partners</a><a href="mailto:hello@basyrix.com">Contact</a></span>
        </div>
        <div className="footer-bottom">
          <span>© 2026 Basyrix. Private build.</span>
          <span>Built in the United Kingdom <i><Icon name="mark" tone="brand" /></i> Designed for the world</span>
        </div>
      </footer>
    </main>
  );
}
