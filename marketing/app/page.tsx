import type { Metadata } from "next";
import SpyShieldHome from "./spyshield-home";

export const metadata: Metadata = {
  title: "SpyShield by Basyrix: check your phone for Pegasus and spyware",
  description:
    "Free Pegasus check for iPhone and Android. SpyShield finds Pegasus, Predator, stalkerware and unknown spyware without reading your messages or photos.",
};

export default function Home() {
  return <SpyShieldHome />;
}
