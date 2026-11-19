"use client";

import Link from "next/link";
import SpyShieldSection from "./spyshield-section";
import { Logo, MotionController } from "./site-chrome";
import { Icon } from "./icons";

const SPYSHIELD = "https://spyshield.basyrix.com";

const STEPS = [
  {
    n: "01",
    title: "Pick your phone",
    body: "iPhone: create the built-in diagnostics file and drop it into Basyrix Shield. It's read in your browser and never uploaded whole. Android: install the Basyrix Shield app.",
  },
  {
    n: "02",
    title: "We check for known indicators and suspicious behaviour",
    body: "Your phone is checked against spyware indicators published by Amnesty, Citizen Lab, Google, Kaspersky and others, and for behaviour that looks like spyware when no indicator matches.",
  },
  {
    n: "03",
    title: "Get a clear answer",
    body: "A plain-English verdict and what to do next. If we find something, we point you to free, confidential help from Access Now's Digital Security Helpline.",
  },
];

const AUDIENCE = [
  {
    title: "Journalists and activists",
    body: "Pegasus and Predator have been used against reporters, campaigners and their families on every continent. Check before you meet a source.",
  },
  {
    title: "Lawyers, executives and officials",
    body: "If you hold information someone powerful wants, you're a target. Re-check whenever investigators expose a new campaign. Basyrix Shield does that automatically.",
    link: { href: "/enterprise#mobile-security", label: "Protecting a whole team? Basyrix Shield for Business" },
  },
  {
    title: "Anyone who feels watched",
    body: "Stalkerware installed by a partner or ex is far more common than mercenary spyware. Basyrix Shield checks for signs of both, and never reads your messages or photos.",
  },
];

const FAQ: { q: string; a: string; link?: { href: string; label: string } }[] = [
  {
    q: "Is it really free?",
    a: "Yes. The Pegasus check, security-update warnings and link checking are free for everyone. Pro adds anti-malware, extends the checks to every spyware family we track, adds suspicious-behaviour checks, and shows detailed evidence and removal steps.",
  },
  {
    q: "What does Pro's anti-malware check?",
    a: "Apps, links and network contacts from your scans are checked against known-malware databases updated every day (MalwareBazaar, ThreatFox and URLhaus), on top of the spyware checks. Like every scan, it finds known threats and suspicious behaviour, not everything. It isn't always-on, real-time protection yet. That arrives with detection and response in the Family plan.",
  },
  {
    q: "What can Basyrix Shield see on my phone?",
    a: "Only what's needed to check for spyware. On iPhone, the diagnostics file is read in your browser and only the technical traces spyware leaves are checked. On Android, the app lists your installed apps after you agree. We never read messages, photos, contacts, calls or location.",
  },
  {
    q: "What if it finds something?",
    a: "Don't reset the phone, because that destroys evidence. Basyrix Shield tells you what was found and what to do next, and links you to Access Now's free, confidential Digital Security Helpline.",
  },
  {
    q: "Do I need an app on iPhone?",
    a: "No. iPhones can produce a diagnostics file from Settings. You open Basyrix Shield in your browser and drop the file in. It takes about ten minutes, most of it waiting for the iPhone.",
  },
  {
    q: "Is the Android app on Google Play?",
    a: "It's on its way. Until then you can download the signed app directly from Basyrix Shield; its SHA-256 fingerprint is published so you can verify it.",
  },
  {
    q: "Can my company use Basyrix Shield?",
    a: "Yes. Basyrix Shield for Business enrols company phones with one code, sends detections into your security tools through Basyrix SecOps or signed webhooks, and shows your whole fleet on the fleet detections map.",
    link: { href: "/enterprise#mobile-security", label: "Basyrix Shield for Business" },
  },
  {
    q: "Can Basyrix Shield guarantee my phone is clean?",
    a: "No tool can. Basyrix Shield checks for known indicators and suspicious behaviour, so a clean result means nothing it knows about was found in what the scan could see. When researchers publish new indicators, your past scans are re-checked and you're alerted.",
  },
];

function HowItWorks() {
  return (
    <div className="sh-block" id="how">
      <div className="sh-head" data-reveal>
        <p className="section-kicker"><span>01</span> How it works</p>
        <h2>Three steps. About ten minutes.</h2>
      </div>
      <ol className="sh-steps">
        {STEPS.map((s) => (
          <li key={s.n} data-reveal>
            <b>{s.n}</b>
            <h3>{s.title}</h3>
            <p>{s.body}</p>
          </li>
        ))}
      </ol>
    </div>
  );
}

function Audience() {
  return (
    <div className="sh-block" id="who">
      <div className="sh-head" data-reveal>
        <p className="section-kicker"><span>02</span> Who it&apos;s for</p>
        <h2>Spyware doesn&apos;t only target spies.</h2>
      </div>
      <div className="sh-audience">
        {AUDIENCE.map((a) => (
          <article key={a.title} data-reveal>
            <h3>{a.title}</h3>
            <p>{a.body}</p>
            {"link" in a && a.link ? <Link className="text-link sh-card-link" href={a.link.href}>{a.link.label} <span><Icon name="arrow-right" /></span></Link> : null}
          </article>
        ))}
      </div>
    </div>
  );
}

function Faq() {
  return (
    <section className="sh-faq" id="faq" aria-labelledby="faq-heading">
      <div className="sh-head" data-reveal>
        <p className="section-kicker"><span>03</span> Questions</p>
        <h2 id="faq-heading">The honest answers.</h2>
      </div>
      <div className="sh-faq-list" data-reveal>
        {FAQ.map((f) => (
          <details key={f.q}>
            <summary>{f.q}</summary>
            <p>{f.a}{f.link ? <> <Link className="text-link" href={f.link.href}>{f.link.label} <span><Icon name="arrow-right" /></span></Link></> : null}</p>
          </details>
        ))}
      </div>
    </section>
  );
}

const PRODUCTS = [
  {
    name: "Basyrix Shield",
    status: "Available now",
    live: true,
    tag: "Free and Pro",
    body: "Checks iPhone and Android for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware. Pro adds anti-malware.",
    points: ["Free Pegasus check and link checking", "Pro: known-malware checks for apps, links and network contacts", "Re-checks when new indicators are published"],
  },
  {
    name: "Basyrix Shield Family",
    status: "Coming soon",
    live: false,
    tag: "Family plan",
    body: "Protection for every device at home: parental controls, plus detection and response that watches the family's phones, tablets and computers and acts when something's wrong.",
    points: ["Parental controls: screen time, app approval and content filters", "Detection and response on every family device", "One dashboard for the whole household"],
  },
  {
    name: "Basyrix Shield Tag",
    status: "Coming soon",
    live: false,
    tag: "Family device",
    body: "A coin-sized LTE GPS tracker for children and adults with autism or special needs who are prone to wandering. No phone needed.",
    points: ["Fits a coin pocket, or sews into clothing", "Live location with safe-place alerts", "Long battery life, and location shared only with the family"],
  },
];

function ComingSoon() {
  return (
    <section className="sh-products" id="coming-soon" aria-labelledby="products-heading">
      <div className="sh-head" data-reveal>
        <p className="section-kicker"><span><Icon name="mark" tone="brand" /></span> The Basyrix Shield family</p>
        <h2 id="products-heading">From one phone to the whole family.</h2>
      </div>
      <div className="sh-product-grid">
        {PRODUCTS.map((p) => (
          <article key={p.name} className={p.live ? "sh-product is-live" : "sh-product"} data-reveal>
            <span className={p.live ? "sh-status is-live" : "sh-status"}><i />{p.status}</span>
            <small>{p.tag}</small>
            <h3>{p.name}</h3>
            <p>{p.body}</p>
            <ul>{p.points.map((pt) => <li key={pt}><Icon name="check" className="sh-check" />{pt}</li>)}</ul>
            {p.live ? (
              <a className="button button-primary" href={SPYSHIELD}>Check my phone free <span><Icon name="arrow-right" /></span></a>
            ) : (
              <a className="button button-secondary" href={`mailto:spyshield@basyrix.com?subject=${encodeURIComponent(`Tell me when ${p.name} launches`)}`}>Tell me when it launches <span><Icon name="arrow-right" /></span></a>
            )}
          </article>
        ))}
      </div>
    </section>
  );
}

export default function SpyShieldHome() {
  return (
    <main id="top" className="sh-page">
      <MotionController />
      <header className="site-header">
        <Logo />
        <nav className="desktop-nav" aria-label="Main navigation">
          <a href="#how">How it works</a>
          <a href="#features">What it finds</a>
          <a href="#link-check">Check a link</a>
          <a href="#pricing">Pricing</a>
          <a href="#coming-soon">Coming soon</a>
          <Link href="/enterprise">For business</Link>
          <Link href="/community">Community</Link>
        </nav>
        <details className="mobile-menu">
          <summary aria-label="Open navigation">
            <span /><span /><span />
          </summary>
          <nav aria-label="Mobile navigation">
            <a href="#how"><span>01</span> How it works</a>
            <a href="#features"><span>02</span> What it finds</a>
            <a href="#link-check"><span>03</span> Check a link</a>
            <a href="#pricing"><span>04</span> Pricing</a>
            <a href="#coming-soon"><span>05</span> Coming soon</a>
            <a href="#faq"><span>06</span> Questions</a>
            <Link href="/enterprise"><span>07</span> For business</Link>
          </nav>
        </details>
        <a className="nav-cta" href={SPYSHIELD}>Check my phone <span><Icon name="external" /></span></a>
      </header>

      <SpyShieldSection hero afterMarquee={<HowItWorks />} afterFeatures={<Audience />} />

      <section className="section" style={{padding:"48px 6%"}}><h2>Phone checks are part of a bigger picture.</h2><p>Explore <Link href="/shield">Shield endpoint and AI browser previews</Link>, investigate connected logs and alerts with <Link href="/secops">SecOps</Link>, and build or deploy detection rules with <Link href="/atlas">Atlas</Link>.</p><p><Link href="/marketplace">Browse 100 integration recipes</Link> or <Link href="/community">share your own community release</Link>.</p></section>
      <ComingSoon />
      <Faq />

      <footer className="site-footer">
        <div>
          <Logo />
          <p>Basyrix Shield checks your phone for known indicators and suspicious behaviour linked to spyware. Made by Basyrix.</p>
        </div>
        <div className="footer-links">
          <span><b>Basyrix Shield</b><a href={SPYSHIELD}>Check my phone</a><a href={`${SPYSHIELD}/downloads/spyshield.apk`}>Android app</a><a href="#link-check">Check a link</a><a href="#pricing">Pricing</a></span>
          <span><b>Help</b><a href="#faq">Questions</a><a href="https://www.accessnow.org/help/">Access Now helpline</a><a href={`${SPYSHIELD}/spyshield-delete-account`}>Delete my account</a></span>
          <span><b>Trust</b><a href={`${SPYSHIELD}/spyshield-privacy`}>Privacy policy</a><a href="#how">How we check</a><a href="mailto:spyshield@basyrix.com">Contact</a></span>
          <span><b>Business</b><Link href="/enterprise#mobile-security">Basyrix Shield for Business</Link><Link href="/enterprise">Enterprise security platform</Link><Link href="/secops">SecOps</Link><Link href="/atlas">Response Atlas</Link><Link href="/marketplace">Marketplace</Link><Link href="/community">Community</Link><a href={`${SPYSHIELD}/spyshield-godseye?demo`}>fleet detections demo</a></span>
        </div>
        <div className="footer-bottom">
          <span>© 2026 Basyrix.</span>
          <span>Built in the United Kingdom <i><Icon name="mark" tone="brand" /></i> Designed for the world</span>
        </div>
      </footer>
    </main>
  );
}
