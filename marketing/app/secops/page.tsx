import type { Metadata } from "next";
import Link from "next/link";
import { ProductOverview } from "../product-overview";

export const metadata: Metadata = { title: "Basyrix | SecOps", description: "Search endpoint and cloud evidence, investigate a situation with Bashir and review its proposed response." };

export default function SecOps() {
  return <ProductOverview product={{
    name: "SecOps", heading: "Search across logs.", emphasis: "Reconstruct the case.",
    intro: "Start with a host, an alert or a phrase. Search tenant-scoped evidence from connected systems and carry the findings into a situation your team can review.",
    action: ["Open log search", "https://secops.basyrix.com/search"], secondary: ["Find a connector", "/marketplace"],
    example: { caption: "Local log search · Example host hunt", lines: ["Logs", '| where Computer =~ "host-07.example.org"', "| project TimeGenerated, Source, Severity, Title", "| order by TimeGenerated desc", "| take 100"], explanation: "Follow the same fully qualified host across Shield and Defender records within the selected time range." },
    details: [
      ["Collect from your stack", "Configure Microsoft, AWS, Google Cloud, Mimecast and Okta sources. Send other evidence through a scoped webhook or a collector built with the SDK."],
      ["Correlate endpoint evidence", "Approved accounts can try the manually set up Windows preview. Where Shield company-device and Defender XDR sources are both configured, use the observed time and enrolled host name to compare their records."],
      ["Investigate a situation", "Group alerts, check the timeline and ask Bashir a question about the evidence. Cloudflare Workers AI answers with context from the current case and earlier cases in your tenant."],
      ["Review and respond", "Test a local detection, record an analyst verdict and send a proposed action through the policy gate. SecOps links the decision and workflow outcome to the situation."],
    ],
    availability: "The local data plane is a pilot with a daily limit of 10,000 ingested events per tenant and a seven-day range per query. Local search supports a KQL subset. A connected Azure workspace supports native KQL under its own permissions.",
  }}>
    <aside className="hub-note" aria-labelledby="secops-endpoint-preview-title">
      <h2 id="secops-endpoint-preview-title">Endpoint evidence for SecOps</h2>
      <p>Shield Premium EDR is a separate pilot and is not enabled in production. The unsigned Windows preview is not verified managed EDR. The desktop antivirus prototype checks selected files on demand, not continuously.</p>
      <div className="hub-actions"><Link className="hub-action" href="/enterprise#enterprise-edr">See Shield endpoint preview scope</Link></div>
    </aside>
  </ProductOverview>;
}
