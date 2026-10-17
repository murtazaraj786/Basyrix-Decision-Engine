import type { Category } from "../feed-catalog";
import type { Platform } from "../types";

/**
 * What to tell someone after a hit. Written for the person holding the phone, not an analyst.
 *
 * The first line for a mercenary/state hit is deliberately "don't wipe it yet": a factory reset
 * destroys the evidence a forensic lab needs to confirm the infection and, often, to help the
 * person seek redress. Access Now's helpline is free for journalists, activists and civil society,
 * which is exactly who these tools are used against -- it is shown on every plan.
 */
export const HELPLINE = "https://www.accessnow.org/help/";
export const STOP_STALKERWARE = "https://stopstalkerware.org/";

export function remediationFor(category: Category | "unknown", platform: Platform, watchware = false): string[] {
  const hardening =
    platform === "ios"
      ? "Turn on Lockdown Mode (Settings > Privacy & Security > Lockdown Mode) -- it has blocked every known Pegasus zero-click chain since its release."
      : "Install every pending system and Google Play system update, and turn on Advanced Protection if your phone offers it.";
  switch (category) {
    case "mercenary":
    case "state":
    case "apt":
    case "surveillanceware":
    case "unknown":
      return [
        "Do not factory-reset the phone yet -- that destroys the evidence needed to confirm the infection.",
        `Contact a specialist for a free forensic check: Access Now Digital Security Helpline (${HELPLINE}) or Amnesty International's Security Lab.`,
        "Until it is checked, assume calls, messages, camera and microphone may be monitored. Move sensitive conversations to a different device.",
        hardening,
        "Update to the latest OS version and restart the phone daily -- many implants do not survive a reboot.",
      ];
    case "forensic":
      return [
        "These traces come from forensic extraction tools, which need physical access to the phone. Think about when the phone was out of your hands (border crossing, arrest, repair).",
        "Change your passcode to a long alphanumeric one and rotate passwords for accounts that were signed in on the phone.",
        `If you believe the extraction was unlawful, a digital-rights helpline can advise: ${HELPLINE}`,
      ];
    case "stalkerware":
    case "monitoring":
      return [
        watchware
          ? "This is a monitoring app. If you did not install it or agree to it, treat it as stalkerware."
          : "This app covertly monitors location, messages and calls, and is usually installed by someone with access to the phone.",
        "Removing it may alert the person who installed it. If you are in an abusive situation, make a safety plan first.",
        `Free, confidential guidance: Coalition Against Stalkerware (${STOP_STALKERWARE}).`,
        "When safe: uninstall it, change your passcode, and review which Google/Apple accounts are signed in.",
      ];
    case "adtech":
      return [
        platform === "ios"
          ? "Reset your advertising identifier and stop apps tracking you (Settings > Privacy & Security > Tracking: turn off Allow Apps to Request to Track)."
          : "Delete your advertising ID (Settings > Security & privacy > More privacy settings > Ads > Delete advertising ID).",
        "Use a browser or DNS ad blocker. These attacks arrive through ordinary ads in apps and websites, without a click.",
        hardening,
        `If you are a journalist, activist or work for a government or NGO, ask for a free forensic check: ${HELPLINE}`,
      ];
    case "commodity":
      return [
        "Uninstall the app, then change passwords for banking and email from a different device.",
        "Tell your bank -- this family steals banking credentials and one-time codes.",
      ];
  }
}
