import type { Metadata } from "next";
import { ProductOverview } from "../product-overview";
import { ShieldAddOns } from "../shield-addons";

export const metadata: Metadata = { title: "Basyrix | Shield", description: "Check phone diagnostics, run private Android app and file checks, and see what is available in Shield Family and endpoint previews." };

export default function Shield() {
  return <ProductOverview product={{
    name: "Shield", heading: "See the device.", emphasis: "Follow its evidence.",
    intro: "Check a phone for spyware and review the evidence. Android also offers private app and file checks. For work devices, approved preview accounts can test Windows and browser evidence workflows.",
    action: ["Open Shield protection", "https://spyshield.basyrix.com/protection"], secondary: ["Check a personal phone", "/"],
    example: { caption: "Windows sensor · Example detection", lines: ["registry_run_key_set", "", "Source     shield-endpoint", "Severity   medium", "Image      updater.exe", "PID        4280"], explanation: "The sensor flags a write to a Run or RunOnce registry value. An analyst can check which process made the change." },
    details: [
      ["Android private checks", "Compare readable installed app files or a file you choose against the bundled exact-hash list. Review sensitive permissions separately: a smartwatch or companion app using a permission is not itself evidence of spyware."],
      ["Phone diagnostics and history", "Check iPhone diagnostics in the browser or choose the separate cloud-assisted Android check. Remove selected personal cloud scans, or delete all personal scan history without deleting your account."],
      ["Windows endpoint preview", "Review supported process and network evidence, including optional Sysmon signals where configured. Company-device evidence can be correlated in SecOps when the relevant sources are connected."],
      ["Managed browser preview", "Apply configured controls on supported AI sites and review policy events. The browser reports the classifier and action while keeping the submitted content off the timeline."],
    ],
    availability: "Windows endpoint and managed browser downloads are unsigned previews for approved accounts. Setup and supported instrumentation are manual. The desktop AV prototype is on demand; the premium managed EDR pilot is not enabled in production.",
  }}>
    <ShieldAddOns detail />
    <section className="shield-downloads" aria-labelledby="wearables-heading">
      <div>
        <h2 id="wearables-heading">Shield Family and wearables</h2>
        <p>Android supports adult circles, voluntary check-ins and SOS. Compare those features with the proposed Bangle.js 2 option. Physical watch pairing and remote family tracking are not available.</p>
      </div>
      <a className="hub-action hub-primary" href="/shield/wearables">Explore Family safety</a>
    </section>
    <section className="shield-downloads" aria-labelledby="android-tools-heading">
      <div>
        <h2 id="android-tools-heading">Private tools on Android</h2>
        <p>Open My location to see your own GPS fix in the foreground without sharing it. The signed Android app has offline Mauritius street detail, UK and Ireland and world overviews, and a coordinate grid.</p>
        <p>Guided containment opens Android settings for actions you choose. The company posture preview also stays on the phone: no session termination, remote commands or MDM.</p>
      </div>
      <a className="hub-action hub-primary" href="https://spyshield.basyrix.com/#scan-android">Get the signed Android app</a>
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
