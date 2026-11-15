//! What to tell someone after a hit: a port of `detect/remediation.ts`. Written for the person
//! holding the phone, not an analyst. Every string is copied byte for byte.

pub const HELPLINE: &str = "https://www.accessnow.org/help/";
pub const STOP_STALKERWARE: &str = "https://stopstalkerware.org/";

pub fn remediation_for(category: &str, platform: &str, watchware: bool) -> Vec<String> {
    let ios = platform == "ios";
    let hardening = if ios {
        "Turn on Lockdown Mode (Settings > Privacy & Security > Lockdown Mode) -- it has blocked every known Pegasus zero-click chain since its release."
    } else {
        "Install every pending system and Google Play system update, and turn on Advanced Protection if your phone offers it."
    };
    match category {
        "mercenary" | "state" | "apt" | "surveillanceware" | "unknown" => vec![
            "Do not factory-reset the phone yet -- that destroys the evidence needed to confirm the infection.".to_owned(),
            format!("Contact a specialist for a free forensic check: Access Now Digital Security Helpline ({HELPLINE}) or Amnesty International's Security Lab."),
            "Until it is checked, assume calls, messages, camera and microphone may be monitored. Move sensitive conversations to a different device.".to_owned(),
            hardening.to_owned(),
            "Update to the latest OS version and restart the phone daily -- many implants do not survive a reboot.".to_owned(),
        ],
        "forensic" => vec![
            "These traces come from forensic extraction tools, which need physical access to the phone. Think about when the phone was out of your hands (border crossing, arrest, repair).".to_owned(),
            "Change your passcode to a long alphanumeric one and rotate passwords for accounts that were signed in on the phone.".to_owned(),
            format!("If you believe the extraction was unlawful, a digital-rights helpline can advise: {HELPLINE}"),
        ],
        "stalkerware" | "monitoring" => vec![
            if watchware {
                "This is a monitoring app. If you did not install it or agree to it, treat it as stalkerware."
            } else {
                "This app covertly monitors location, messages and calls, and is usually installed by someone with access to the phone."
            }
            .to_owned(),
            "Removing it may alert the person who installed it. If you are in an abusive situation, make a safety plan first.".to_owned(),
            format!("Free, confidential guidance: Coalition Against Stalkerware ({STOP_STALKERWARE})."),
            "When safe: uninstall it, change your passcode, and review which Google/Apple accounts are signed in.".to_owned(),
        ],
        "adtech" => vec![
            if ios {
                "Reset your advertising identifier and stop apps tracking you (Settings > Privacy & Security > Tracking: turn off Allow Apps to Request to Track)."
            } else {
                "Delete your advertising ID (Settings > Security & privacy > More privacy settings > Ads > Delete advertising ID)."
            }
            .to_owned(),
            "Use a browser or DNS ad blocker. These attacks arrive through ordinary ads in apps and websites, without a click.".to_owned(),
            hardening.to_owned(),
            format!("If you are a journalist, activist or work for a government or NGO, ask for a free forensic check: {HELPLINE}"),
        ],
        "commodity" => vec![
            "Uninstall the app, then change passwords for banking and email from a different device.".to_owned(),
            "Tell your bank -- this family steals banking credentials and one-time codes.".to_owned(),
        ],
        // The TypeScript switch has no default: an unknown category has no remediation.
        _ => Vec::new(),
    }
}
