/**
 * The guided device hunt: what a person can check on their own phone, where to find it, and which
 * field of `check_device_findings` each answer belongs in. ChatGPT walks the user through these one
 * at a time (see plugin/skills/hunt-for-spyware/SKILL.md) and submits what they report.
 *
 * Every step maps onto something spyshield-api's detection engine actually evaluates -- package
 * ids, profile identifiers, domains, the Android capability heuristics (accessibility, device admin,
 * notification access, hidden icon, sideloaded), and device posture. Steps that only produce advice
 * (no field) say so, so the model never implies a check ran when it didn't.
 *
 * Paths vary by manufacturer and OS version; each step gives the common route plus what to search
 * for in Settings when the menu differs.
 */
export type Platform = "ios" | "android";

export interface HuntStep {
  id: string;
  title: string;
  where: string;
  look_for: string;
  /** The check_device_findings field this answer goes in, or null for advice-only steps. */
  report_as: string | null;
  red_flags: string[];
}

const SAFETY: HuntStep = {
  id: "safety",
  title: "Before you start: your safety",
  where: "No setting -- read this first.",
  look_for:
    "If you think a specific person is watching your phone (a partner, family member or employer), removing or disabling something can alert them. If you might be in danger, consider doing this from a device they can't access, and talk to a specialist helpline first: Access Now Digital Security Helpline (accessnow.org/help) or, for partner abuse, a local domestic-violence service (stopstalkerware.org lists them).",
  report_as: null,
  red_flags: [],
};

const DEEPER = (platform: Platform): HuntStep => ({
  id: "deep_scan",
  title: platform === "ios" ? "Deeper scan: iPhone diagnostic report" : "Deeper scan: Android bug report",
  where:
    platform === "ios"
      ? "Press and hold both volume buttons and the side button for 1-1.5 seconds (a short vibration). After ~10 minutes the report appears in Settings > Privacy & Security > Analytics & Improvements > Analytics Data, named sysdiagnose_... Share it to Files."
      : "Turn on Developer options (Settings > About phone > tap Build number 7 times), then Developer options > Take bug report > Full report. Share the .zip to Files when it's ready.",
  look_for:
    "This checks running processes, crash logs and system records against known spyware indicators -- things you can't see in Settings. Use the scan_device_file tool: the file is read on this device and only the extracted indicators are sent.",
  report_as: null,
  red_flags: [],
});

const IOS: HuntStep[] = [
  SAFETY,
  {
    id: "ios_version",
    title: "iOS version",
    where: "Settings > General > About > iOS Version.",
    look_for: "The exact version number (for example 17.6.1). Old versions are open to exploits that newer ones fix.",
    report_as: "device.os_version",
    red_flags: ["An update is waiting in Settings > General > Software Update and hasn't been installed."],
  },
  {
    id: "ios_profiles",
    title: "Configuration profiles and device management",
    where: "Settings > General > VPN & Device Management. Tap each entry, then More Details.",
    look_for:
      "Any profile, management (MDM) entry or VPN you didn't install yourself. Report the profile name and, from More Details, its identifier (looks like com.example.profile) and the server address of any management entry.",
    report_as: "profiles (name or identifier); domains (any server address)",
    red_flags: [
      "A management profile on a personal phone that no employer or school gave you.",
      "A profile whose name looks like a system component, or with a certificate you don't recognise.",
    ],
  },
  {
    id: "ios_lockdown",
    title: "Lockdown Mode",
    where: "Settings > Privacy & Security > Lockdown Mode.",
    look_for: "Whether it's on. Lockdown Mode blocks most of the attack routes mercenary spyware has used.",
    report_as: "posture.lockdown_mode",
    red_flags: [],
  },
  {
    id: "ios_jailbreak",
    title: "Signs of a jailbreak",
    where: "Swipe to the App Library and search for each name.",
    look_for: "Apps named Cydia, Sileo, Zebra, Filza, unc0ver, checkra1n, palera1n, Dopamine or TrollStore that you didn't install.",
    report_as: "posture.rooted (true if any are present)",
    red_flags: ["Any of these on a phone you never jailbroke."],
  },
  {
    id: "ios_account",
    title: "Your Apple Account sign-ins",
    where: "Settings > [your name] > scroll to the device list. Also Settings > [your name] > Sign-In & Security.",
    look_for:
      "Devices you don't own, or a phone number / email you didn't add. Someone with your Apple Account password can read iCloud backups, messages and location without touching the phone -- the most common iPhone \"spyware\" in practice.",
    report_as: null,
    red_flags: ["An unknown device in the list.", "A trusted phone number you don't recognise."],
  },
  {
    id: "ios_links",
    title: "Suspicious messages and links",
    where: "Messages, iMessage, WhatsApp, email.",
    look_for: "Unexpected messages with links, especially ones that pushed you to tap quickly (parcel, bank, account warnings). Paste them in -- they're checked with check_link.",
    report_as: "domains or urls (or use check_link)",
    red_flags: ["A link you tapped from a sender you didn't know, shortly before the phone started behaving oddly."],
  },
  DEEPER("ios"),
];

const ANDROID: HuntStep[] = [
  SAFETY,
  {
    id: "android_version",
    title: "Android version and security update",
    where: "Settings > About phone > Android version (shows the Android version and the Android security update date).",
    look_for: "The Android version and the security update date. Updates older than a few months leave known holes open.",
    report_as: "device.os_version and device.security_patch (YYYY-MM-DD)",
    red_flags: [],
  },
  {
    id: "android_admins",
    title: "Device admin apps",
    where: "Settings > Security & privacy > More security settings > Device admin apps (search Settings for \"device admin\").",
    look_for: "Every app listed with admin turned on, other than Find My Device or something your employer installed. Admin rights stop an app being uninstalled.",
    report_as: "apps[].is_device_admin = true (one entry per app)",
    red_flags: ["An admin app with a generic name like \"System Service\" or \"Sync\"."],
  },
  {
    id: "android_accessibility",
    title: "Accessibility services",
    where: "Settings > Accessibility > Installed apps (or Downloaded apps / Installed services).",
    look_for: "Any app with its accessibility service turned on that you didn't enable for a disability or a tool you use. Accessibility lets an app read everything on screen.",
    report_as: "apps[].has_accessibility = true",
    red_flags: ["An accessibility service you don't remember turning on."],
  },
  {
    id: "android_notifications",
    title: "Notification access",
    where: "Settings > Apps > Special app access > Notification access (search Settings for \"notification access\").",
    look_for: "Apps allowed to read your notifications, other than your watch, car or a messaging app you chose. This lets an app read message previews from every other app.",
    report_as: "apps[].reads_notifications = true",
    red_flags: [],
  },
  {
    id: "android_apps",
    title: "Apps you don't recognise",
    where:
      "Settings > Apps > See all apps (use the menu to show system apps too). Tap an unfamiliar app: App details shows whether it came from Google Play, and Permissions shows what it can do. The package name (like com.example.app) appears in App details on many phones, or in the Play Store link.",
    look_for:
      "Apps you didn't install, apps with no icon on the home screen or app drawer, and anything named like a system component that didn't come from Google Play or the phone maker's store.",
    report_as: "apps[] (name, package_id if visible, from_store, icon_visible, permissions)",
    red_flags: [
      "No icon in the app drawer but present in Settings > Apps.",
      "Installed from outside a store and holding SMS, call log, microphone, camera or location permissions.",
    ],
  },
  {
    id: "android_unknown_sources",
    title: "Who can install apps outside the store",
    where: "Settings > Apps > Special app access > Install unknown apps.",
    look_for: "Any app (often a browser or file manager) allowed to install apps. Stalkerware is almost always installed this way.",
    report_as: "posture.unknown_sources (true if any app is allowed)",
    red_flags: [],
  },
  {
    id: "android_play_protect",
    title: "Google Play Protect",
    where: "Play Store > your profile picture > Play Protect.",
    look_for: "Whether scanning is on. Stalkerware installers often ask you to turn it off.",
    report_as: "posture.play_protect",
    red_flags: ["Play Protect off when you didn't turn it off."],
  },
  {
    id: "android_debugging",
    title: "Developer options and USB debugging",
    where: "Settings > System > Developer options (only exists if it was turned on).",
    look_for: "Whether Developer options exists and whether USB debugging is on. USB debugging lets anyone with the phone and a cable install apps silently.",
    report_as: "posture.developer_options and posture.adb_enabled",
    red_flags: ["Developer options turned on when you never turned it on."],
  },
  {
    id: "android_root",
    title: "Root",
    where: "Look for apps named Magisk, SuperSU, KingRoot or Kingo Root.",
    look_for: "Any of these on a phone you didn't root yourself.",
    report_as: "posture.rooted",
    red_flags: [],
  },
  {
    id: "android_files",
    title: "Leftover installer files",
    where: "Files app > Downloads (and Browse > Installed apps / APKs on some phones).",
    look_for: "Files ending in .apk you didn't download, often with generic names like update.apk or system.apk.",
    report_as: "file_names",
    red_flags: [],
  },
  {
    id: "android_links",
    title: "Suspicious messages and links",
    where: "SMS, WhatsApp, email.",
    look_for: "Unexpected messages with links. Paste them in -- they're checked with check_link.",
    report_as: "domains or urls (or use check_link)",
    red_flags: [],
  },
  DEEPER("android"),
];

export function huntGuide(platform: Platform): HuntStep[] {
  return platform === "ios" ? IOS : ANDROID;
}
