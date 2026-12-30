import type { Metadata } from "next";
import SpyShieldHome from "./spyshield-home";

export const metadata: Metadata = {
  title: "Basyrix | Check your phone for spyware",
  description:
    "Free Pegasus check for iPhone and Android. Basyrix Shield checks for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware, without reading your messages or photos. Pro adds known-malware indicator checks. Explore the separate Shield AV and enterprise EDR previews.",
};

export default function Home() {
  return <SpyShieldHome />;
}
