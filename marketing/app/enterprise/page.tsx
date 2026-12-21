import type { Metadata } from "next";
import EnterpriseHome from "./enterprise-home";

export const metadata: Metadata = {
  title: "Basyrix | Enterprise security control plane",
  description:
    "Explore Basyrix Cloud Labs for AWS, Azure, Google Cloud and OCI, plus SecOps with Bashir, Shield device evidence, Response Atlas and governed automation.",
};

export default function Enterprise() {
  return <EnterpriseHome />;
}
