import type { Metadata } from "next";
import SpyShieldHome from "./spyshield-home";

export const metadata: Metadata = {
  title: "Basyrix Shield: check your phone for Pegasus and spyware",
  description:
    "Free Pegasus check for iPhone and Android. Basyrix Shield checks for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware, without reading your messages or photos. Pro adds anti-malware.",
};

export default function Home() {
  return <SpyShieldHome />;
}
