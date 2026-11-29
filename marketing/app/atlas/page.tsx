import type { Metadata } from "next";
import { ProductOverview } from "../product-overview";

export const metadata: Metadata = { title: "Basyrix | Atlas", description: "Map a threat report to ATT&CK and review detection rules for Sentinel, Splunk, Elastic and Sigma." };

export default function Atlas() {
  return <ProductOverview product={{
    name: "Atlas", heading: "Read the report.", emphasis: "Write the detection.",
    intro: "Explore ATT&CK techniques and their defensive recommendations. Bring a threat report into the generator to produce reviewable rules for your own stack.",
    action: ["Explore Atlas", "https://atlas.basyrix.com/"], secondary: ["Open detection generator", "https://atlas.basyrix.com/detections"],
    example: { caption: "ATT&CK · Example technique", lines: ["T1547", "", "Boot or Logon Autostart Execution", "", "Tactics     Persistence", "            Privilege Escalation"], explanation: "Open a technique to review defensive recommendations and the evidence your team can collect." },
    details: [
      ["Map the report", "Parse indicators and identify techniques in the browser. The Atlas catalog connects ATT&CK techniques with defensive measures and investigation guidance."],
      ["Review the output", "Inspect the generated detection, check its tests and download a rule for Sentinel, Splunk, Elastic or Sigma into your repository."],
      ["Deploy to Sentinel", "With paid deployment, connect your own Azure application, validate a template and preview its changes. An analyst approves the selected workspace and the scheduled rule starts disabled."],
    ],
    availability: "The technique catalog is public. Detection generation and downloads require the appropriate entitlement. Sentinel deployment also requires a paid Atlas or enterprise role, Azure consent and a scoped customer connection.",
  }} />;
}
