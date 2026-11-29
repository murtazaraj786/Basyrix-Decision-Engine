"use client";

import { useState } from "react";
import { ProductVideo, type ProductClip } from "../product-video";

const views: { name: string; clip: ProductClip; description: string; href: string }[] = [
  { name: "SecOps", clip: "secops-monitor", description: "Follow a grouped alert into its evidence, prior cases and proposed next action.", href: "https://secops.basyrix.com/monitor" },
  { name: "Fleet map", clip: "godseye", description: "Explore detections across enrolled devices and drill into the affected fleet.", href: "https://spyshield.basyrix.com/fleet-map?demo" },
  { name: "Decision Engine", clip: "decision-fabric", description: "Trace the policy, authority and outcome of a decision in the fabric.", href: "https://deceng.basyrix.com/fabric" },
  { name: "Council", clip: "policy-council", description: "Compare the panel’s assessments and inspect the evidence behind its review.", href: "https://council.basyrix.com/council" },
  { name: "Hyper-Automation", clip: "hyper-automation", description: "Follow an approved workflow from its trigger through the action and audit trail.", href: "https://auto.basyrix.com/automation" },
];

export default function WorkspaceTour() {
  const [selected, setSelected] = useState(0);
  const view = views[selected];
  return (
    <section className="workspace-tour" id="engines" aria-label="Product walkthroughs">
      <div className="tour-controls" role="group" aria-label="Choose a product recording">
        {views.map((item, index) => <button key={item.clip} type="button" aria-pressed={selected === index} onClick={() => setSelected(index)}>{item.name}</button>)}
      </div>
      <figure>
        <ProductVideo name={view.clip} alt={view.description} controls eager />
        <figcaption aria-live="polite">
          <div><strong>{view.name} walkthrough</strong><p>{view.description}</p></div>
          <a href={view.href}>Open {view.name}</a>
        </figcaption>
      </figure>
    </section>
  );
}
