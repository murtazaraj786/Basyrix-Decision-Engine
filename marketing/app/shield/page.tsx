import type { Metadata } from "next";
import { ProductOverview } from "../product-overview";
import { ShieldAddOns } from "../shield-addons";

export const metadata: Metadata = { title: "Basyrix | Shield", description: "Phone spyware checks and previews of Shield antivirus, Windows endpoint detection and managed browser controls." };

export default function Shield() {
  return <ProductOverview product={{
    name: "Shield", heading: "See the device.", emphasis: "Follow its evidence.",
    intro: "Check phones for spyware and collect Windows endpoint detections with Shield. Enrol company devices to investigate their findings in SecOps, with or without a Defender connection.",
    action: ["Open Shield protection", "https://spyshield.basyrix.com/protection"], secondary: ["Check a personal phone", "/"],
    example: { caption: "Windows sensor · Example detection", lines: ["registry_run_key_set", "", "Source     shield-endpoint", "Severity   medium", "Image      updater.exe", "PID        4280"], explanation: "The sensor flags a write to a Run or RunOnce registry value. An analyst can check which process made the change." },
    details: [
      ["Phone checks", "Check iPhone diagnostics in the browser or review installed apps on Android with consent. Shield looks for known spyware indicators and suspicious behaviour."],
      ["Windows endpoint preview", "Collect process and network evidence with Sysmon. Open the device timeline, or send fleet detections to SecOps and search alongside Defender XDR alerts."],
      ["Managed browser preview", "Apply configured controls on supported AI sites and review policy events. The browser reports the classifier and action while keeping the submitted content off the timeline."],
    ],
    availability: "Windows endpoint and managed browser protection are unsigned previews for approved accounts. Windows deployment requires Sysmon for these detections. The AV and premium EDR add-ons remain in development.",
  }}>
    <ShieldAddOns detail />
    <section className="shield-downloads" aria-labelledby="wearables-heading">
      <div>
        <h2 id="wearables-heading">Shield Family and wearables</h2>
        <p>Compare the planned phone-only Family subscription and Pro Plus Bangle.js 2 watch-and-tracker bundle.</p>
      </div>
      <a className="hub-action hub-primary" href="/shield/wearables">Explore Family plans</a>
    </section>
    <section className="shield-downloads" aria-labelledby="downloads-heading">
      <div>
        <h2 id="downloads-heading">Download Shield agents</h2>
        <p>Get the Windows endpoint sensor and browser extension, with their current version, SHA-256 checksums and installation steps.</p>
        <p>These agents are unsigned previews. An approved Shield account is required for downloads.</p>
      </div>
      <a className="hub-action hub-primary" href="https://spyshield.basyrix.com/protection#agents">Open agent downloads</a>
    </section>
  </ProductOverview>;
}
