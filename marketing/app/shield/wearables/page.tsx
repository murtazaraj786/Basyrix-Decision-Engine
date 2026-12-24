import type { Metadata } from "next";
import styles from "./wearables.module.css";
import { HubLayout } from "../../hub-layout";

export const metadata: Metadata = {
  title: "Shield Family & Wearables | Basyrix",
  description: "Explore Shield’s working Android phone safety tools, private offline maps and proposed Family wearable plans. See what is available today and what is still being tested.",
};

const APK = "https://spyshield.basyrix.com/downloads/spyshield.apk";
const LOCATION = "https://spyshield.basyrix.com/my-location";
const PRIVACY = "https://spyshield.basyrix.com/spyshield-privacy";

function Icon({ kind }: { kind: "shield" | "map" | "family" | "watch" }) {
  return <svg aria-hidden="true" width="28" height="28" viewBox="0 0 28 28" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
    {kind === "shield" && <><path d="M14 3 24 7v7c0 5-3.7 8.6-10 11-6.3-2.4-10-6-10-11V7z"/><path d="m9 14 3 3 7-7"/></>}
    {kind === "map" && <><path d="M4 7l7-3 6 3 7-3v17l-7 3-6-3-7 3zM11 4v17M17 7v17"/><circle cx="17" cy="11" r="3" fill="currentColor" stroke="none"/></>}
    {kind === "family" && <><circle cx="14" cy="7" r="3"/><circle cx="5" cy="13" r="2.5"/><circle cx="23" cy="13" r="2.5"/><path d="M8 24v-5a6 6 0 0 1 12 0v5M2 22v-4a3 3 0 0 1 4-3M26 22v-4a3 3 0 0 0-4-3"/></>}
    {kind === "watch" && <><rect x="6" y="6" width="16" height="16" rx="4"/><path d="M10 6V2h8v4m-8 16v4h8v-4m-4-13v5l3 2"/></>}
  </svg>;
}

const liveTools = [
  { kind: "shield", title: "Check your phone", text: "Start a private installed-app check on Android. Shield hashes readable base and split APK files against its bundled known-hash snapshot, without uploading the inspected files. You can also fingerprint a file you choose.", note: "On demand · known indicators · not whole-device antivirus" },
  { kind: "map", title: "Find your own position", text: "Open My location to see your phone’s real GPS fix and accuracy on an offline map. Start explicitly, stop anytime, and the visible session ends within five minutes. No background collection or sharing.", note: "Mauritius streets · UK/Ireland & worldwide overviews" },
  { kind: "family", title: "Stay in touch", text: "Family circles, invitations, check-ins and SOS are available. You choose your circle and can review its privacy controls. SOS is a circle activity message, not an emergency-services call.", note: "No live location sharing between people yet" },
] as const;

export default function WearablesPage() {
  return <HubLayout>
    <div className={styles.page}>
      <header className={styles.hero}>
        <div className={styles.heroCopy}>
          <p className={styles.label}>SHIELD FAMILY / PHONE &amp; WEARABLES</p>
          <div className={styles.badge}><span className={styles.liveDot} /> Signed Android v1.0.7 available</div>
          <h1>Safety starts with <span>the phone.</span></h1>
          <p className={styles.intro}>Know what’s on your device, see your own location privately, and keep your circle connected. Start with the tools that work today. Explore a wearable when it’s ready.</p>
          <div className={styles.actions}>
            <a className={styles.primary} href={APK}>Download Android app <span aria-hidden="true">↓</span></a>
            <a className={styles.secondary} href="#plans">Compare planned prices <span aria-hidden="true">↗︎</span></a>
          </div>
          <p className={styles.heroFine}>Android APK · <a href="https://spyshield.basyrix.com/downloads/spyshield.apk.sha256">SHA-256 checksum</a> · <a href={PRIVACY}>Privacy policy</a></p>
        </div>
        <figure className={styles.visual} aria-labelledby="concept-caption">
          <div className={styles.visualTop}><span>FAMILY / DEVICE CONCEPT</span><span className={styles.tag}>PHONE FIRST</span></div>
          <div className={styles.scene} aria-hidden="true">
            <div className={styles.orbit}/>
            <div className={styles.phone}>
              <div className={styles.phoneTop}><span>SHIELD</span><span>ANDROID</span></div>
              <div className={styles.phoneSeal}><Icon kind="shield"/></div>
              <strong>My device</strong>
              <small>Protection toolkit</small>
              <div className={styles.phoneRows}>
                <span><Icon kind="shield"/> Private checks</span>
                <span><Icon kind="map"/> My location</span>
                <span><Icon kind="family"/> Family circle</span>
              </div>
            </div>
            <div className={styles.linkLine}><span/><span/><span/></div>
            <div className={styles.watchWrap}>
              <div className={styles.watch}><div className={styles.watchFace}><Icon kind="watch"/><span>SHIELD</span><small>Concept</small></div></div>
              <span className={styles.watchFlag}>PLANNED</span>
            </div>
          </div>
          <figcaption id="concept-caption">Concept illustration of the phone-first system and planned wearable. Not a product screenshot or released watch app.</figcaption>
        </figure>
      </header>

      <section className={styles.navStrip} aria-label="Explore Shield family">
        <a href="#today"><strong>01</strong><span>What works now</span><span aria-hidden="true">↘︎</span></a>
        <a href="#maps"><strong>02</strong><span>Private location</span><span aria-hidden="true">↘︎</span></a>
        <a href="#hardware"><strong>03</strong><span>Wearable path</span><span aria-hidden="true">↘︎</span></a>
        <a href="#plans"><strong>04</strong><span>Plans &amp; prices</span><span aria-hidden="true">↘︎</span></a>
      </section>

      <section id="today" aria-labelledby="today-heading">
        <p className={styles.label}>01 / AVAILABLE TODAY</p>
        <div className={styles.sectionHeading}>
          <h2 id="today-heading">A toolkit, not just a map.</h2>
          <p>Real app features you can try now. A known-hash match is evidence to review; no match is not proof that a device is safe.</p>
        </div>
        <div className={styles.featureGrid}>
          {liveTools.map(tool => <article key={tool.kind} className={styles.feature}>
            <div className={styles.featureIcon}><Icon kind={tool.kind}/></div>
            <h3>{tool.title}</h3><p>{tool.text}</p><p className={styles.featureNote}>{tool.note}</p>
          </article>)}
        </div>
        <div className={styles.review}>
          <Icon kind="shield"/>
          <div><h3>Review the evidence, then decide.</h3><p>Optional consent-based cloud spyware checks are separate from private scans. Android and cloud checks keep permission and wearable companion-app review signals separate from spyware verdicts. For serious known-indicator findings, owner-led guidance can open Android’s own settings; it does not disable networks, kill processes or remove apps automatically.</p></div>
          <a className={styles.textLink} href="/shield#shield-av-preview">See AV preview limits <span aria-hidden="true">↗︎</span></a>
        </div>
      </section>

      <section id="maps" className={styles.mapSection} aria-labelledby="maps-heading">
        <div className={styles.mapVisual} aria-hidden="true">
          <svg viewBox="0 0 520 360" fill="none" preserveAspectRatio="xMidYMid slice">
            <defs><pattern id="wearGrid" width="44" height="44" patternUnits="userSpaceOnUse"><path d="M44 0H0V44" stroke="#405d54" strokeWidth="1" opacity=".45"/></pattern></defs>
            <rect width="520" height="360" fill="url(#wearGrid)"/>
            <g stroke="#90ebbf" opacity=".3" strokeWidth="1.5"><circle cx="260" cy="180" r="132"/><circle cx="260" cy="180" r="92"/><circle cx="260" cy="180" r="50"/><path d="M260 20v320M100 180h320"/></g>
            <circle cx="260" cy="180" r="55" stroke="#92f8cf" strokeDasharray="6 6" strokeWidth="2" fill="#92f8cf" fillOpacity=".08"/>
            <circle cx="260" cy="180" r="12" fill="#92f8cf" stroke="#16362b" strokeWidth="6"/>
            <path d="M260 122v-23h70" stroke="#92f8cf" strokeWidth="1.5"/>
            <rect x="331" y="85" width="78" height="27" rx="6" fill="#142b24" stroke="#638b7a"/>
            <text x="370" y="103" fill="#d4f8e7" textAnchor="middle" fontSize="10">ACCURACY</text>
          </svg>
          <div className={styles.mapLegend}><span>OFFLINE POSITION DISPLAY</span><span>Illustration · no actual coordinates</span></div>
        </div>
        <div className={styles.mapCopy}>
          <p className={styles.label}>02 / PRIVATE BY DESIGN</p>
          <h2 id="maps-heading">Your location stays with you.</h2>
          <p>Android’s foreground-only GPS display uses bundled public maps. Our web My location page also uses your browser and operating system with explicit permission; it keeps your position local and stops when you switch away.</p>
          <ul className={styles.coverage}>
            <li><strong>Mauritius</strong><span>Offline street and coastline detail</span></li>
            <li><strong>UK &amp; Ireland</strong><span>Major-road and coastline overview</span></li>
            <li><strong>Worldwide</strong><span>Overview or coordinate grid; not full street maps</span></li>
          </ul>
          <div className={styles.actions}>
            <a className={styles.primary} href={LOCATION}>Open My location <span aria-hidden="true">↗︎</span></a>
            <a className={styles.secondary} href="/location-demo/">See sample street map</a>
          </div>
          <p className={styles.heroFine}>No private location is sent to a map service. The public sample map uses fictional devices only.</p>
        </div>
      </section>

      <section id="hardware" aria-labelledby="hardware-heading">
        <p className={styles.label}>03 / THE WEARABLE PATH</p>
        <div className={styles.sectionHeading}>
          <h2 id="hardware-heading">Why Bangle.js 2?</h2>
          <p>Open-source Espruino firmware and customisable JavaScript apps make this third-party GPS watch the chosen development path. Shield integration is still in development.</p>
        </div>
        <div className={styles.pathGrid}>
          <article><div className={styles.featureIcon}><Icon kind="watch"/></div><strong className={styles.step}>01 / WATCH</strong><h3>On-wrist GPS</h3><p>Bangle.js 2 can obtain a location fix. Hardware validation and an accessible Shield watch experience are still to be tested.</p></article>
          <article><div className={styles.featureIcon}><Icon kind="map"/></div><strong className={styles.step}>02 / PHONE BRIDGE</strong><h3>Nearby phone required</h3><p>Planned online updates require a compatible paired phone over Bluetooth Low Energy. The watch is not a standalone cellular tracker.</p></article>
          <article><div className={styles.featureIcon}><Icon kind="family"/></div><strong className={styles.step}>03 / FAMILY</strong><h3>Future circle integration</h3><p>Watch sharing, remote family GPS and the separate tracker are not enabled or shipping. Battery, connection and coverage need physical testing.</p></article>
        </div>
        <div className={styles.hardwareFooter}><a className={styles.textLink} href="https://www.espruino.com/Bangle.js2">Explore the manufacturer’s Bangle.js 2 documentation <span aria-hidden="true">↗︎</span></a><span className={styles.pending}>Development preview · no preorders</span></div>
      </section>

      <section id="plans" aria-labelledby="plans-heading">
        <p className={styles.label}>04 / PROPOSED PRICING</p>
        <div className={styles.sectionHeading}>
          <h2 id="plans-heading">Planned plans and prices</h2>
          <p>Not available to order. These are proposed prices, not active subscriptions. Launch features and hardware compatibility remain subject to testing.</p>
        </div>
        <div className={styles.cards}>
          <article className={styles.plan}>
            <p className={styles.label}>SOFTWARE ONLY</p><h3>Family</h3>
            <div className={styles.price}>£38 <small>/ year</small></div>
            <p>Proposed annual software plan.</p>
            <ul><li>Planned basic, consent-based phone location sharing</li><li>Family safety controls and Shield security checks</li><li>No watch or tracker required</li></ul>
            <div className={styles.finePlan}>Planned subscription · no checkout</div>
          </article>
          <article className={`${styles.plan} ${styles.plus}`}>
            <p className={styles.label}>HARDWARE + SOFTWARE</p><h3>Pro Plus</h3>
            <div className={styles.price}>£340 <small>one-off</small></div>
            <p>Plus £38 per year for the proposed Family subscription.</p>
            <ul><li>Planned Bangle.js 2 watch and separate tracker</li><li>Includes the planned Family features</li><li>Tracker model, connectivity and coverage not yet specified</li></ul>
            <div className={styles.finePlan}>Planned bundle · no preorders</div>
          </article>
        </div>
      </section>

      <section className={styles.faqSection} aria-labelledby="faq-heading">
        <div><p className={styles.label}>05 / GOOD TO KNOW</p><h2 id="faq-heading">Before you rely on it.</h2><p>Shield offers supplementary safety and security tools, not emergency monitoring. Always keep a separate emergency plan and access to emergency services.</p></div>
        <div className={styles.faq}>
          <details><summary>Can another family member see my live location?</summary><p>No. The phone and website My location displays are for your own position, with active foreground permission. Family circles, check-ins and SOS work without remote location sharing.</p></details>
          <details><summary>Will the watch work without a phone?</summary><p>Not as a standalone online tracker. Bangle.js 2 has GPS, but the planned Shield integration needs a nearby compatible phone. The independent tracker is not specified or released.</p></details>
          <details><summary>Does Family include full antivirus or EDR?</summary><p>No. The current private scans match known indicators in inspected files, and other specific previews have limited platform coverage. Whole-device real-time antivirus, premium EDR and automatic containment are not promised in this plan.</p><a href="/shield#shield-av-preview">See Shield’s AV preview</a></details>
          <details><summary>How do I stop or clear my position?</summary><p>Press Stop or leave the My location screen. A session expires within five minutes. Android and browser permissions remain under your control.</p><a href={PRIVACY}>Read the privacy policy</a></details>
        </div>
      </section>
    </div>
  </HubLayout>;
}
