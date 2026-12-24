"use client";

import Link from "next/link";
import { useState } from "react";
import "./shield-front-door.css";
import { ShieldAddOns } from "./shield-addons";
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
    body: "If you hold information someone powerful wants, you're a target. If you save a scan to your account, Shield can re-check it when researchers publish new indicators.",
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
    a: "Yes. The Pegasus check, security-update warnings and link checking are free for everyone. Pro adds known-malware indicator checks, extends the checks to every spyware family we track, adds suspicious-behaviour checks, and shows detailed evidence and removal steps.",
  },
  {
    q: "Does Shield include full antivirus?",
    a: "No. Android’s private checks match readable app files or a file you choose against an on-device indicator snapshot. Pro’s cloud-assisted checks are separate. The desktop antivirus prototype scans files on demand, not in the background.",
    link: { href: "/shield#shield-av-preview", label: "Explore the Shield AV preview" },
  },
  {
    q: "What can Basyrix Shield see on my phone?",
    a: "iPhone diagnostics are read in your browser. On Android, the optional cloud-assisted check uses technical details you agree to submit, not messages, photos or contacts. Private app and file checks run on your phone. The separate My location screen uses your GPS only when you start it and does not upload your position.",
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
    a: "Use the signed download directly from Basyrix Shield. Open the Android download instructions to verify the current APK and signing-certificate SHA-256 fingerprints.",
  },
  {
    q: "Can my company use Basyrix Shield?",
    a: "Yes. Shield for Business can enrol authorised company phones and forward their submitted detections to Basyrix SecOps or a signed webhook. Enrolment does not enable location tracking, managed containment or full endpoint protection.",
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
        <p className="section-kicker">How it works</p>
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
        <p className="section-kicker">Who it&apos;s for</p>
        <h2>Who uses a phone check?</h2>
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
        <h2 id="faq-heading">Questions about your scan</h2>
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
    body: "Checks iPhone and Android for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware. Pro adds known-malware indicator checks.",
    points: ["Free Pegasus check and link checking", "Pro: known-malware checks for apps, links and network contacts", "Re-checks when new indicators are published"],
  },
  {
    name: "Basyrix Shield Family",
    status: "Available on Android",
    live: true,
    tag: "Family safety",
    body: "Consenting adults can make a private circle, check in or send an SOS to the circle. Joining does not switch on location sharing.",
    points: ["Each adult accepts their own invitation", "Location-free check-ins and SOS", "Review who has access, pause sharing or leave"],
    action: { href: "/shield/wearables", label: "Explore Family safety" },
  },
  {
    name: "Bangle.js 2 watch",
    status: "Proposed",
    live: false,
    tag: "Wearables concept",
    body: "A proposed watch option for Shield Family. Android can review wearable-related permissions, but that is not watch pairing or a safety tracking service.",
    points: ["Wearable permission review is available on Android", "Physical watch pairing is not available", "No child tracking, remote GPS or emergency dispatch"],
    action: { href: "/shield/wearables", label: "See the wearable proposal" },
  },
];

function ShieldOptions() {
  return (
    <section className="sh-products" id="coming-soon" aria-labelledby="products-heading">
      <div className="sh-head" data-reveal>
        <p className="section-kicker"><span><Icon name="mark" tone="brand" /></span> The Basyrix Shield family</p>
        <h2 id="products-heading">Check your phone. Stay in touch.</h2>
      </div>
      <div className="sh-product-grid">
        {PRODUCTS.map((p) => (
          <article key={p.name} className={p.live ? "sh-product is-live" : "sh-product"} data-reveal>
            <span className={p.live ? "sh-status is-live" : "sh-status"}><i />{p.status}</span>
            <small>{p.tag}</small>
            <h3>{p.name}</h3>
            <p>{p.body}</p>
            <ul>{p.points.map((pt) => <li key={pt}><Icon name="check" className="sh-check" />{pt}</li>)}</ul>
            <Link className={p.live ? "button button-primary" : "button button-secondary"} href={p.action?.href ?? SPYSHIELD}>{p.action?.label ?? "Check my phone free"} <span><Icon name="arrow-right" /></span></Link>
          </article>
        ))}
      </div>
    </section>
  );
}

const CAPTURES = {
  iphone: {
    label: "iPhone",
    title: "Use the diagnostics your iPhone already makes.",
    note: "Shield walks you through finding the iOS diagnostics file. It reads the file in your browser; you don’t upload the whole report.",
    alt: "Basyrix Shield’s iPhone scanner with instructions and an empty diagnostics file chooser",
    href: `${SPYSHIELD}/#scan-ios`,
  },
  android: {
    label: "Android",
    title: "Check installed apps, or start with a bug report.",
    note: "The Android app inspects installed apps and signatures after you agree. You can also use the browser to open an Android bug report.",
    alt: "Basyrix Shield’s Android scanner showing the app download and an empty bug report chooser",
    href: `${SPYSHIELD}/#scan-android`,
  },
} as const;

function ScannerPreview() {
  const [phone, setPhone] = useState<keyof typeof CAPTURES>("iphone");
  const capture = CAPTURES[phone];
  return (
    <section className="sh-front-section sh-scanner-preview" id="scanner-preview" aria-labelledby="scanner-preview-heading">
      <div className="sh-front-copy">
        <p className="section-kicker">Inside the scanner</p>
        <h2 id="scanner-preview-heading">See how a check starts.</h2>
        <div className="sh-front-select" role="group" aria-label="Choose a scanner preview">
          {Object.entries(CAPTURES).map(([key, { label }]) => (
            <button type="button" key={key} aria-pressed={phone === key} aria-controls="scanner-capture" onClick={() => setPhone(key as keyof typeof CAPTURES)}>
              {label}
            </button>
          ))}
        </div>
        <div className="sh-front-detail" aria-live="polite">
          <h3>{capture.title}</h3>
          <p>{capture.note}</p>
        </div>
        <a className="sh-front-link" href={capture.href}>Open the {capture.label} check <Icon name="arrow-right" /></a>
      </div>
      <figure className="sh-front-frame" id="scanner-capture">
        <div className="sh-front-frame-label">
          <span>Basyrix Shield</span>
          <span>{capture.label} scanner</span>
        </div>
        <a aria-label={`Open full-size ${capture.label} scanner screenshot`} href={`/product/shield-${phone}.webp`}>
          <picture key={phone} className="sh-front-capture">
            <source media="(max-width: 640px)" srcSet={`/product/shield-${phone}-mobile.webp`} />
            <img src={`/product/shield-${phone}.webp`} alt={capture.alt} loading="lazy" decoding="async" />
          </picture>
        </a>
        <figcaption>Actual scanner interface. No diagnostics were selected.</figcaption>
      </figure>
    </section>
  );
}

const PLATFORM_ROUTES = [
  { title: "Shield for teams", text: "Enrol and review company devices.", href: "/shield" },
  { title: "Investigate in SecOps", text: "Follow endpoint evidence into an investigation.", href: "/secops" },
  { title: "Explore Atlas", text: "Turn threat reports into detections you can review.", href: "/atlas" },
  { title: "Explore Cloud Labs", text: "Practise securing AWS, Azure, GCP and OCI in isolated labs.", href: "/enterprise#cloud-labs" },
];

function PlatformPreview() {
  return (
    <section className="sh-front-section sh-platform-preview" id="platform-preview" aria-labelledby="platform-preview-heading">
      <div className="sh-front-copy">
        <p className="section-kicker">Beyond a phone check</p>
        <h2 id="platform-preview-heading">Explore the Basyrix platform.</h2>
        <p>See how security teams follow a detection from a device into an investigation, review a proposed response, and practise the same skills in Cloud Labs.</p>
        <Link className="button button-secondary" href="/enterprise">Explore the platform <span><Icon name="arrow-right" /></span></Link>
        <a className="sh-front-link" href={`${SPYSHIELD}/protection#agents`}>Get Windows and browser agents <Icon name="arrow-right" /></a>
      </div>
      <ul className="sh-platform-routes" aria-label="Basyrix product areas">
        {PLATFORM_ROUTES.map(({ title, text, href }, index) => (
          <li key={href}>
            <Link href={href}>
              <span className="sh-route-index" aria-hidden="true">0{index + 1}</span>
              <span><b>{title}</b><span className="sh-route-text">{text}</span></span>
              <Icon name="arrow-right" />
            </Link>
          </li>
        ))}
      </ul>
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
            <a href="#how">How it works</a>
            <a href="#features">What it finds</a>
            <a href="#link-check">Check a link</a>
            <a href="#pricing">Pricing</a>
            <a href="#coming-soon">Coming soon</a>
            <a href="#faq">Questions</a>
            <Link href="/enterprise">For business</Link>
          </nav>
        </details>
        <a className="nav-cta" href={SPYSHIELD}>Check my phone <span><Icon name="external" /></span></a>
      </header>

      <SpyShieldSection hero afterMarquee={<><HowItWorks /><ScannerPreview /></>} afterFeatures={<Audience />} />

      <ShieldAddOns />
      <PlatformPreview />
      <ShieldOptions />
      <Faq />

      <footer className="site-footer">
        <div>
          <Logo />
          <p>Basyrix Shield checks your phone for known indicators and suspicious behaviour linked to spyware. Made by Basyrix.</p>
        </div>
        <div className="footer-links">
          <span><b>Basyrix Shield</b><a href={SPYSHIELD}>Check my phone</a><a href={`${SPYSHIELD}/downloads/spyshield.apk`}>Android app</a><a href="#link-check">Check a link</a><a href="#shield-av-preview">Shield AV preview</a><a href="#pricing">Pricing</a></span>
          <span><b>Help</b><a href="#faq">Questions</a><a href="https://www.accessnow.org/help/">Access Now helpline</a><a href={`${SPYSHIELD}/spyshield-delete-account`}>Delete my account</a></span>
          <span><b>Trust</b><a href={`${SPYSHIELD}/spyshield-privacy`}>Privacy policy</a><a href="#how">How we check</a><Link href="/enterprise#build-checks">How we build</Link><a href="mailto:spyshield@basyrix.com">Contact</a></span>
          <span><b>Business</b><Link href="/enterprise#mobile-security">Basyrix Shield for Business</Link><Link href="/enterprise">Enterprise security platform</Link><Link href="/enterprise#enterprise-edr">Enterprise EDR preview</Link><Link href="/secops">SecOps</Link><Link href="/atlas">Response Atlas</Link><Link href="/marketplace">Marketplace</Link><Link href="/enterprise#cloud-labs">Cloud Labs</Link><Link href="/community">Community</Link></span>
        </div>
        <div className="footer-bottom">
          <span>© 2026 Basyrix.</span>
          <span>Built in the United Kingdom <i><Icon name="mark" tone="brand" /></i> Designed for the world</span>
        </div>
      </footer>
    </main>
  );
}
