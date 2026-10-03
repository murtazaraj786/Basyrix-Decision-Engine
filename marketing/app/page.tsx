import type { Metadata } from "next";
import SpyShieldHome from "./spyshield-home";

export const metadata: Metadata = {
  title: "SpyShield by Basyrix: check your phone for Pegasus and spyware",
  description:
    "Free Pegasus check for iPhone and Android. SpyShield checks for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware, without reading your messages or photos.",
};

export default function Home() {
  return <SpyShieldHome />;
}
