import type { Metadata } from "next";
import styles from "./wearables.module.css";
import { HubLayout } from "../../hub-layout";

export const metadata: Metadata = {
  title: "Shield Family & Wearables | Basyrix",
  description: "A preview of Shield's planned family safety plans, with optional Bangle.js 2 and a separate tracker.",
};

export default function WearablesPage() {
  return <HubLayout>
    <div className={styles.page}>
      <header className={styles.hero}>
        <div>
          <p className={styles.label}>SHIELD FAMILY / PRODUCT PREVIEW</p>
          <h1>Start with the phone.<br/><span>Add a watch when it helps.</span></h1>
          <p>We’re designing family safety around location sharing that people can choose to start and stop. Start with software only, or explore the planned watch and tracker bundle.</p>
          <div className="hub-actions">
            <a className="hub-action hub-primary" href="#plans">Compare planned prices</a>
            <a className="hub-action" href="/location-demo/">Try the sample map</a>
          </div>
        </div>
        <figure className={styles.panel} aria-labelledby="concept-caption">
          <div className={styles.watch} aria-hidden="true">
            <div className={styles.face}><span>SHIELD</span><strong>12:08</strong><small>Sharing off</small></div>
          </div>
          <figcaption id="concept-caption">Concept illustration · not a released watch app</figcaption>
        </figure>
      </header>
      <section id="plans" aria-labelledby="plans-heading">
        <p className={styles.label}>TWO WAYS TO START</p>
        <h2 id="plans-heading">Planned plans and prices</h2>
        <p>Not available to order. Launch details, supported phones and tracker specifications are not confirmed.</p>
        <div className={styles.cards}>
          <article><p className={styles.label}>SOFTWARE ONLY</p><h3>Family</h3>
            <p className={styles.price}>£38 <small>/ year</small></p>
            <ul><li>Planned basic, consent-based phone location sharing</li><li>Family safety controls and Shield security checks</li><li>No watch or tracker required</li></ul>
          </article>
          <article><p className={styles.label}>HARDWARE + SOFTWARE</p><h3>Pro Plus</h3>
            <p className={styles.price}>£340 <small>one-off</small></p>
            <p>Plus £38 per year for the Family subscription.</p>
            <ul><li>Planned Bangle.js 2 watch and separate tracker</li><li>Includes the planned Family features</li><li>Separate tracker model, connectivity and coverage not yet specified</li></ul>
          </article>
        </div>
      </section>
      <section className={styles.notes} aria-labelledby="hardware-heading">
        <h2 id="hardware-heading">Why Bangle.js 2?</h2>
        <p>Bangle.js 2 is a third-party smartwatch with open-source Espruino firmware and customisable JavaScript apps. It can get a GPS fix on the watch, but the planned Shield watch integration needs a nearby compatible phone over Bluetooth Low Energy to send updates online. The watch is not a standalone cellular tracker.</p>
        <a href="https://www.espruino.com/Bangle.js2">Read Espruino’s watch documentation</a>
        <div className={styles.faq}>
          <details><summary>Can I share a live location today?</summary><p>Not from this preview. The sample map uses fictional device data. The proposed watch and tracker are not emergency devices or substitutes for emergency services.</p></details>
          <details><summary>Does Family include full antivirus?</summary><p>No. Shield’s current antivirus previews have limited scan or selected-file checks, depending on the platform. This plan does not promise full-device real-time antivirus.</p><a href="/shield#shield-av-preview">See what Shield AV can do today</a></details>
        </div>
      </section>
    </div>
  </HubLayout>;
}
