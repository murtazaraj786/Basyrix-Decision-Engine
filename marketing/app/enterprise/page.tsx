import type { Metadata } from "next";
import EnterpriseHome from "./enterprise-home";

export const metadata: Metadata = {
  title: "Basyrix | Enterprise security control plane",
  description:
    "Connect logs, alerts, endpoint evidence and AI data controls with SecOps, Shield, Atlas, governed response and a community integration marketplace.",
};

export default function Enterprise() {
  return <EnterpriseHome />;
}
