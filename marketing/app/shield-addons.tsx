import Link from "next/link";
import "./shield-addons.css";

export function ShieldAddOns({ detail = false }: { detail?: boolean }) {
  return (
    <section className="shield-addons" id="shield-av-preview" aria-labelledby="shield-addons-heading">
      <div className="shield-addons-intro">
        <p className="section-kicker">In development</p>
        <h2 id="shield-addons-heading">Beyond the phone scan.</h2>
        <p>The existing Shield spyware checks stay as they are. The Shield antivirus (AV) add-on and enterprise endpoint detection and response (EDR) are separate previews, not protection included in a live paid plan.</p>
        <div className="shield-addons-actions">
          {!detail && <Link href="/shield#shield-av-preview">Explore the Shield AV preview</Link>}
          <Link href="/enterprise#enterprise-edr">Explore enterprise EDR</Link>
        </div>
      </div>
      <div className="shield-addons-details">
        <article>
          <p className="shield-addons-label">01 · Shield AV preview</p>
          <h3>Check a file when you choose.</h3>
          <p>On Windows, the on-demand preview uses a separately installed ClamAV engine to scan a chosen file or folder. It does not require Microsoft Defender. It does not watch files in real time or quarantine them.</p>
          <p>The Android and packaged iOS previews check hashes of files you select. They do not scan the whole phone. The iOS preview is packaged for testing, and the Android hash check is not yet in the public APK.</p>
        </article>
        <article>
          <p className="shield-addons-label">02 · Enterprise EDR preview</p>
          <h3>Investigate evidence from enrolled devices.</h3>
          <p>The Windows sensor and managed browser send supported events into a device timeline for investigation. Their 0.1.1 downloads are unsigned previews for approved accounts. A premium, tenant-gated EDR add-on is in development, not generally available.</p>
        </article>
      </div>
    </section>
  );
}
