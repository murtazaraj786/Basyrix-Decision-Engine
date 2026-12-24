import Link from "next/link";
import { HubLayout } from "../hub-layout";
import { EvidenceExplorer, type EvidenceView } from "./evidence-explorer";
import "./enterprise-showcase.css";

type Capture = { src: string; alt: string; caption: string };

const labs = "https://labs.basyrix.com/";
const atlas = "https://atlas.basyrix.com/";
const automation = "https://auto.basyrix.com/automation";
const council = "https://council.basyrix.com/council";

const sections = [
  ["Cloud Labs", "#cloud-labs"],
  ["SecOps + Bashir", "#secops-bashir"],
  ["Shield for Business", "#mobile-security"],
  ["EDR & Antivirus", "#endpoint-protection"],
  ["Response Atlas", "#response-atlas"],
  ["Hyper-Automation", "#hyper-automation"],
  ["Marketplace & Community", "#ecosystem"],
] as const;

const labViews: EvidenceView[] = [
  {
    label: "Guided labs",
    heading: "Find it, fix it, prove it.",
    copy: "Inspect a seeded misconfiguration, run the assessment, make the guided repair and check it again. Keep the saved result or download the assessment as JSON.",
    src: "/product/labs-assessment.webp",
    alt: "Cloud Labs exercise assessment with individual control results and remediation guidance",
    caption: "Cloud Labs assessment · Sample lab data",
  },
  {
    label: "Playgrounds",
    heading: "Start with an isolated account.",
    copy: "Try editable plans using each provider’s native APIs. Start with S3, a Google Cloud VPC, an Azure network security group or an OCI bucket, then export your plan and change history.",
    src: "/product/labs-playground.webp",
    alt: "Cloud Labs engineering playground with an editable native cloud API plan",
    caption: "Cloud Labs engineering playground · Sample lab data",
  },
  {
    label: "Cost estimator",
    heading: "Price the real resources separately.",
    copy: "Compare supported compute and object-storage presets from provider price lists. Quotes show rates, quantities and sources; a missing price is shown as unavailable, not zero.",
    src: "/product/labs-pricing.webp",
    alt: "Cloud Labs cost estimator with provider, region, hourly rate and sample total",
    caption: "Cloud Labs cost estimator · Sample estimates",
  },
];

const responseViews: EvidenceView[] = [
  {
    label: "Design a workflow",
    heading: "Make the response repeatable.",
    copy: "Connect a trigger, reasoning, a policy gate and an action in Hyper-Automation. Review saved workflows and their run history.",
    src: "/product/hyper-automation.jpg",
    alt: "Hyper-Automation application showing its workflow canvas",
    caption: "Hyper-Automation workspace · Sample data",
    clip: "hyper-automation",
  },
  {
    label: "Inspect the decision",
    heading: "See why an action was allowed or denied.",
    copy: "For workflows using the Decision Engine, a gate sits before the action. Unresolved conditions deny by default. The run keeps the decision and result for review.",
    src: "/product/decision-fabric.jpg",
    alt: "Decision Engine Fabric design reference showing the policy and decision canvas",
    caption: "Decision Engine design reference · Not a production run",
    clip: "decision-fabric",
  },
  {
    label: "Bring in Council",
    heading: "Compare assessments side by side.",
    copy: "Use Council to review different model assessments and their supporting evidence in a shared workspace. It is a separate review tool, not a replacement for approval.",
    src: "/product/policy-council.jpg",
    alt: "Policy Council shared review workspace",
    caption: "Council workspace · Sample data",
    clip: "policy-council",
  },
];

function CaptureFrame({ src, alt, caption, hero = false }: Capture & { hero?: boolean }) {
  return (
    <figure className="showcase-frame">
      <div className="showcase-frame-top"><span aria-hidden="true" /><span>Product screen</span></div>
      {/* Original UI captures need no resize proxy. The linked file preserves the full frame. */}
      <a className="showcase-image-link" href={src} target="_blank" rel="noopener noreferrer" aria-label={`View full-size screenshot (opens in a new tab): ${alt}`}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={src} alt={alt} loading={hero ? "eager" : "lazy"} fetchPriority={hero ? "high" : undefined} decoding="async" />
      </a>
      <figcaption><span>{caption}</span><a href={src} target="_blank" rel="noopener noreferrer" aria-label={`Open full-size screenshot (new tab): ${alt}`}>Full size</a></figcaption>
    </figure>
  );
}

function Points({ points }: { points: readonly (readonly [string, string])[] }) {
  return <dl className="showcase-points">{points.map(([title, detail]) => <div key={title}><dt>{title}</dt><dd>{detail}</dd></div>)}</dl>;
}

export default function EnterpriseHome() {
  return (
    <HubLayout>
      <div className="enterprise-showcase">
        <header className="showcase-hero">
          <div className="showcase-hero-copy">
            <h1>Follow the evidence.<br /><span>Decide what runs.</span></h1>
            <p>Bring endpoint detections, cloud logs and Defender XDR alerts into one investigation. Review the evidence, decide what action to take and keep a record of what ran.</p>
            <div className="hub-actions">
              <a className="hub-action hub-primary" href="#engines">Explore the platform</a>
              <a className="hub-action" href="#contact">Request a walkthrough</a>
            </div>
          </div>
          <CaptureFrame hero src="/product/secops-monitor.jpg" alt="Bashir overview in SecOps showing related situations, campaigns and recurring entities" caption="Bashir overview · Sample cases" />
        </header>

        <nav className="showcase-index" id="engines" aria-label="On this page">
          <span>Explore Basyrix</span>
          <ul>{sections.map(([label, href]) => <li key={href}><a href={href}>{label}</a></li>)}</ul>
        </nav>

        <section className="showcase-section showcase-labs" id="cloud-labs" aria-labelledby="cloud-labs-title">
          <div className="showcase-section-header">
            <p className="showcase-label">Cloud Labs</p>
            <h2 id="cloud-labs-title">Break nothing. Learn by fixing it.</h2>
            <p>Practise cloud security and engineering in isolated AWS, Azure, Google Cloud and Oracle Cloud environments. No customer cloud credentials or connection are used.</p>
            <ul className="showcase-provider-list" aria-label="Available cloud providers">
              <li>AWS</li><li>Azure</li><li>Google Cloud</li><li>Oracle Cloud</li>
            </ul>
          </div>
          <EvidenceExplorer name="labs" label="Explore Cloud Labs tools" views={labViews} />
          <div className="showcase-section-foot">
            <p>Labs use emulated management APIs. They don’t run real VMs, databases or Kubernetes clusters. Sign in with your Basyrix account to start.</p>
            <a className="hub-action hub-primary" href={labs}>Open Cloud Labs</a>
          </div>
        </section>

        <section className="showcase-section" id="secops-bashir" aria-labelledby="secops-bashir-title">
          <div className="showcase-feature">
            <div className="showcase-section-header">
              <p className="showcase-label">SecOps + Bashir</p>
              <h2 id="secops-bashir-title">Turn related alerts into one case.</h2>
              <p>Start with a host, alert or phrase. Search connected evidence and build a timeline your team can review.</p>
              <Points points={[
                ["Search across sources", "Correlate endpoint detections with connected cloud logs and Defender XDR evidence."],
                ["Ask Bashir about the case", "Bashir uses Cloudflare Workers AI with context from the current case and prior cases in your tenant. Review its answer against the evidence."],
                ["Review the response", "Record an analyst verdict and take a proposed action through policy and approval before it runs."],
              ]} />
              <div className="hub-actions"><Link className="hub-action hub-primary" href="/secops">Explore SecOps</Link><Link className="hub-action" href="/marketplace">Find an integration</Link></div>
            </div>
            <div className="showcase-feature-media">
              <CaptureFrame src="/product/secops-monitor.jpg" alt="Bashir in SecOps showing links between sample campaigns, situations and recurring entities" caption="Bashir in SecOps · Sample cases" />
              <details className="showcase-recording"><summary>Watch the SecOps recording</summary>
                <video controls playsInline muted preload="none" poster="/product/secops-monitor.jpg" aria-label="Silent recording of the SecOps monitoring workspace">
                  <source src="/product/secops-monitor.webm" type="video/webm" /><source src="/product/secops-monitor.mp4" type="video/mp4" />
                </video>
              </details>
            </div>
          </div>
        </section>

        <section className="showcase-section" id="mobile-security" aria-labelledby="shield-business-title">
          <div className="showcase-feature showcase-feature-reversed">
            <div className="showcase-section-header">
              <p className="showcase-label">Shield for Business</p>
              <h2 id="shield-business-title">See the device behind the alert.</h2>
              <p>Enrol authorised company phones and bring their submitted findings into your investigation. The Android company posture preview is local to the phone; it does not enrol, enforce policy or send location to your team.</p>
              <Points points={[
                ["Review device findings", "See what Shield reports from an enrolled device and review the underlying evidence before taking action."],
                ["Send on the evidence", "Route findings into SecOps or a signed webhook, where your team can review them alongside other signals."],
              ]} />
              <div className="hub-actions"><Link className="hub-action hub-primary" href="/shield">Explore Shield</Link><a className="showcase-text-link" href="https://spyshield.basyrix.com/protection#agents">Get the endpoint agents</a><a className="showcase-text-link" href="/location-demo/">Try the map concept with fictional data</a></div>
            </div>
            <CaptureFrame src="/product/shield-android.webp" alt="Shield web scanner before an Android bug report has been added" caption="Shield web scanner · Android bug report screen" />
          </div>
        </section>

        <section className="showcase-section" id="endpoint-protection" aria-labelledby="endpoint-protection-title">
          <div className="showcase-section-header">
            <p className="showcase-label">Shield endpoint protection</p>
            <h2 id="endpoint-protection-title">Investigate an endpoint. Check a file.</h2>
            <p>Two separate previews: endpoint evidence for SecOps teams, and on-demand file checks for people who want to inspect a specific file.</p>
          </div>
          <div className="showcase-endpoint-grid">
            <article className="showcase-build showcase-endpoint-panel" id="enterprise-edr" aria-labelledby="enterprise-edr-title">
              <p className="showcase-label">Tenant-gated Windows preview</p>
              <h3 id="enterprise-edr-title">Premium EDR</h3>
              <p>Approved accounts can try unsigned Windows and managed browser agents with manual setup. Review supported evidence in the endpoint timeline and, for configured company sources, correlate it with available SecOps records.</p>
              <p className="showcase-endpoint-scope">The separate premium tenant-gated pilot is not enabled in production. This is not verified managed EDR or remote device location.</p>
              <a className="showcase-text-link" href="https://spyshield.basyrix.com/protection#agents">Check endpoint preview access</a>
            </article>
            <article className="showcase-build showcase-endpoint-panel" id="antivirus-preview" aria-labelledby="antivirus-preview-title">
              <p className="showcase-label">On-demand preview</p>
              <h3 id="antivirus-preview-title">Antivirus add-on</h3>
              <p>The Windows and macOS desktop prototype uses a separately installed ClamAV engine to scan one file you choose, without relying on Microsoft Defender. The signed Android scanner checks readable app files or a file you select against bundled exact-hash indicators; the iOS implementation is a Swift package preview, not a released app.</p>
              <p className="showcase-endpoint-scope">On-demand checks only. No real-time protection, automatic quarantine or full-device antivirus coverage.</p>
              <Link className="showcase-text-link" href="/shield#shield-av-preview">See what Shield checks</Link>
            </article>
          </div>
        </section>

        <section className="showcase-section" id="response-atlas" aria-labelledby="atlas-title">
          <div className="showcase-feature">
            <div className="showcase-section-header">
              <p className="showcase-label">SOC Response Atlas</p>
              <h2 id="atlas-title">Make the threat report useful.</h2>
              <p>Map a report to ATT&amp;CK, review what your analysts can collect and turn it into a detection your team can own.</p>
              <Points points={[
                ["Browse the public catalogue", "Explore techniques, defensive recommendations and evidence to look for."],
                ["Review before deployment", "With the appropriate access, generate and inspect rules for Sentinel, Splunk, Elastic or Sigma. Paid Sentinel deployment requires approval and starts the new rule disabled."],
              ]} />
              <div className="hub-actions"><Link className="hub-action hub-primary" href="/atlas">Explore Atlas</Link><a className="hub-action" href={atlas}>Open the public catalogue</a></div>
            </div>
            <CaptureFrame src="/product/atlas-catalog.webp" alt="SOC Response Atlas technique catalogue and defensive guidance" caption="SOC Response Atlas · Public catalogue" />
          </div>
        </section>

        <section className="showcase-section showcase-response" id="hyper-automation" aria-labelledby="automation-title">
          <div className="showcase-section-header">
            <p className="showcase-label">Hyper-Automation &amp; Council</p>
            <h2 id="automation-title">Show your working.</h2>
            <p>Design a response, make the policy decision explicit and preserve an audit trail for the actions the workflow takes.</p>
          </div>
          <EvidenceExplorer name="response" label="Follow the response workflow" views={responseViews} />
          <div className="hub-actions"><a className="hub-action hub-primary" href={automation}>Open Hyper-Automation</a><a className="hub-action" href={council}>Open Council</a></div>
        </section>

        <section className="showcase-section" id="ecosystem" aria-labelledby="ecosystem-title">
          <div className="showcase-section-header">
            <p className="showcase-label">Marketplace &amp; Community</p>
            <h2 id="ecosystem-title">Build on the tools you already use.</h2>
            <p>Check the permissions and setup for an integration, or choose a published hunt, parser or playbook to review before adding it to your workspace.</p>
          </div>
          <div className="showcase-directory" id="platform">
            <Link href="/marketplace"><h3>Integration Marketplace</h3><p>Find setup recipes, prerequisites and connector permissions.</p></Link>
            <Link href="/community"><h3>Community Exchange</h3><p>Use a versioned hunt, parser or playbook, or share one your team made.</p></Link>
            <a href="https://mail.basyrix.com/"><h3>Mail</h3><p>Open the team mailbox and manage secure messages.</p></a>
            <a href="https://operate.basyrix.com/"><h3>Business Operations</h3><p>Open the workspace for FinOps, DataOps and governance.</p></a>
          </div>
        </section>

        <section className="showcase-section showcase-trust" id="security" aria-labelledby="trust-title">
          <div className="showcase-section-header">
            <p className="showcase-label">Trust</p>
            <h2 id="trust-title">Review before response.</h2>
            <p>A situation keeps the underlying alerts, analyst feedback and policy decisions together. A proposed response can pass through a policy gate and approval before a workflow runs.</p>
          </div>
          <div className="showcase-build" id="build-checks">
            <h3>How we build</h3>
            <p>We lock JavaScript dependency versions and check them for known vulnerabilities. Our build pipeline selects tests for the parts of Basyrix that changed. On Cloudflare Workers, our Rust services use a small UTC timestamp adapter that we maintain.</p>
            <a className="showcase-text-link" href="https://github.com/murtazaraj786/Basyrix-Decision-Engine#readme">Read the project documentation</a>
          </div>
        </section>

        <section className="showcase-section showcase-contact" id="company" aria-labelledby="contact">
          <div className="showcase-section-header">
            <h2 id="contact">Bring a case to a walkthrough.</h2>
            <p>Show us how your team investigates today. We can walk through the relevant source, investigation and approval steps together.</p>
          </div>
          <div className="hub-actions"><a className="hub-action hub-primary" href="mailto:hello@basyrix.com?subject=Basyrix%20product%20demo">Request a walkthrough</a><a className="hub-action" href="mailto:hello@basyrix.com?subject=Basyrix%20design%20partner">Become a design partner</a></div>
        </section>
      </div>
    </HubLayout>
  );
}
