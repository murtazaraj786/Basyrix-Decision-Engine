import type { Metadata } from "next";
import Link from "next/link";
import { HubLayout } from "../hub-layout";

export const metadata: Metadata = {
  title: "Basyrix | Workspace directory",
  description: "Open Basyrix workspaces for cloud practice, investigations and policy-gated automation.",
};

const workspaces = [
  ["SecOps", "https://secops.basyrix.com", "Investigate related alerts, search across logs and ask Bashir about the evidence in a case."],
  ["Hyper-Automation", "https://auto.basyrix.com", "Build workflows, review the policy decision and see what ran."],
  ["Response Atlas", "https://atlas.basyrix.com", "Map threat reports to ATT&CK and find detection and response guidance."],
  ["Decision Engine", "https://deceng.basyrix.com", "Explore the policy gates behind automated actions."],
  ["Council", "https://council.basyrix.com", "Review deliberations and decisions in a shared workspace."],
  ["Shield", "/shield", "Check phone diagnostics and links. Explore the AV add-on preview for on-demand scans or the enterprise EDR premium preview for Windows endpoint triage in enabled tenants."],
];

export default function WorkspacePage() {
  return (
    <HubLayout>
      <header className="platform-intro">
        <h1>Open a workspace.</h1>
        <div><p>Go straight to the Basyrix tools for investigation, cloud practice and policy-gated response. Some workspaces require a Basyrix sign-in.</p>
          <div className="hub-actions"><a className="hub-action" href="#workspace-directory">See all workspaces</a></div>
        </div>
      </header>
      <section className="platform-notes" aria-label="Cloud practice and build checks">
        <article>
          <h2>Cloud Labs</h2>
          <p>Practise with AWS, Azure, Google Cloud and Oracle Cloud in isolated emulators. Work through guided fixes, download an assessment, try API plans or estimate costs for supported services.</p>
          <a href="https://labs.basyrix.com/">Open Cloud Labs</a>
        </article>
        <article>
          <h2>How we build</h2>
          <p>See how Basyrix checks dependencies and tests the components that changed.</p>
          <Link href="/enterprise#build-checks">See the build checks</Link>
        </article>
      </section>
      <section className="directory" id="workspace-directory" aria-labelledby="workspace-directory-heading">
        <h2 id="workspace-directory-heading">Security and operations</h2>
        <div className="directory-list">
          {workspaces.map(([name, href, description]) => (
            <Link href={href} key={href}><h3>{name}</h3><p>{description}</p><span aria-hidden="true">↗</span></Link>
          ))}
        </div>
      </section>
    </HubLayout>
  );
}
