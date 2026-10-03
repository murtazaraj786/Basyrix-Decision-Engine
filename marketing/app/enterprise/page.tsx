import type { Metadata } from "next";
import EnterpriseHome from "./enterprise-home";

export const metadata: Metadata = {
  title: "Basyrix Enterprise Security: AI-native decision infrastructure",
  description:
    "Basyrix turns fragmented signals across SecOps, FinOps, DataOps and GovernanceOps into explainable, policy-driven action, with Basyrix Shield for Business protecting your team's phones.",
};

export default function Enterprise() {
  return <EnterpriseHome />;
}
