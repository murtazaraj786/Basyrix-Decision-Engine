import Link from "next/link";
import { Icon } from "../icons";
import { HubLayout } from "../hub-layout";
import WorkspaceTour from "./workspace-tour";

const products = [
  { name: "Shield", href: "/shield", text: "Collect phone evidence and investigate Windows endpoint detections with the preview sensor." },
  { name: "SecOps", href: "/secops", text: "Search logs across sources, group related alerts and ask Bashir about the evidence on a case." },
  { name: "Atlas", href: "/atlas", text: "Map a threat report to ATT&CK and review the detection rule your team will own." },
  { name: "Marketplace", href: "/marketplace", text: "Find integration recipes and check the permissions and setup steps for each source." },
  { name: "Community", href: "/community", text: "Publish a versioned hunt, parser or playbook, or use a release another team has shared." },
  { name: "Cloud labs", href: "https://labs.basyrix.com/", text: "Practise cloud and security engineering in a dedicated lab workspace." },
  { name: "Mail", href: "https://mail.basyrix.com/", text: "Open the team mailbox and manage secure messages." },
  { name: "Shield fleet map", href: "https://spyshield.basyrix.com/fleet-map?demo", text: "Explore a sample fleet and inspect the device detections behind each location." },
  { name: "Business Operations", href: "https://operate.basyrix.com/", text: "Open the operations workspace for FinOps, DataOps and governance work." },
];

export default function EnterpriseHome() {
  return (
    <HubLayout>
      <header className="platform-intro">
        <h1>Follow the evidence.<br/><span>Decide what runs.</span></h1>
        <div><p>Bring endpoint detections, cloud logs and Defender XDR alerts into one investigation. Take a finding through policy, approval and response in Basyrix.</p>
          <div className="hub-actions"><a className="hub-action hub-primary" href="#engines">See the workspaces</a><a className="hub-action" href="#contact">Talk to us</a></div>
        </div>
      </header>
      <WorkspaceTour />
      <section className="directory" id="platform">
        <h2>Choose your workspace</h2>
        <div className="directory-list">{products.map(item => <Link href={item.href} key={item.href}><h3>{item.name}</h3><p>{item.text}</p><span aria-hidden="true"><Icon name="external" /></span></Link>)}</div>
      </section>
      <section className="platform-notes">
        <article id="mobile-security"><h2>Shield for Business</h2><p>Enrol company phones, review fleet detections and send findings into SecOps or a signed webhook. The Windows sensor preview adds endpoint evidence for investigations.</p>
          <Link href="/shield">Explore Shield</Link> <a href="https://spyshield.basyrix.com/protection#agents">Get the endpoint agents</a> <a href="https://spyshield.basyrix.com/fleet-map?demo">Try the fleet demo</a></article>
        <article id="security"><h2>Review before response</h2><p>A situation keeps the underlying alerts, analyst feedback and policy decisions together. A proposed response can pass through the policy gate and an approval before a workflow runs.</p>
          <p id="build-checks"><strong>How we build.</strong> We lock JavaScript dependency versions and check them for known vulnerabilities. Our build pipeline selects tests for the parts of Basyrix that changed. On Cloudflare Workers, our Rust services use a small UTC timestamp adapter that we maintain.</p>
          <a href="https://deceng.basyrix.com/fabric">Explore Decision Engine</a></article>
      </section>
      <section className="platform-contact" id="company">
        <div id="contact"><h2>Bring a case to a walkthrough.</h2><p>Show us how your team investigates today. We can walk through the relevant source, investigation and approval steps together.</p></div>
        <div className="hub-actions"><a className="hub-action hub-primary" href="mailto:hello@basyrix.com?subject=Basyrix%20product%20demo">Request a walkthrough</a><a className="hub-action" href="mailto:hello@basyrix.com?subject=Basyrix%20design%20partner">Become a design partner</a></div>
      </section>
    </HubLayout>
  );
}
