//! Detection for spyware nobody has published indicators for yet, device exposure and hygiene,
//! and suspicious-link shapes: ports of `detect/android.ts`, `detect/ios.ts`,
//! `detect/exposure.ts` and `detect/links.ts`. See those files for the reasoning behind each
//! rule; keep the rules and strings aligned with TypeScript.

use std::collections::HashSet;

use super::ioc::{host_of, is_ipv4};
use super::remediation::remediation_for;
use crate::js::{lower, Js};
use crate::text::{basename, js_num, js_trim, scheme_prefix, underscore_runs};
use crate::types::{Artifacts, Device, Finding, PackageInfo};

fn heuristic(value: impl Into<String>) -> (String, String) {
    ("heuristic".to_owned(), value.into())
}

// ---- Android -------------------------------------------------------------------------------------

const TRUSTED_INSTALLERS: [&str; 13] = [
    "com.android.vending",
    "com.google.android.feedback",
    "com.amazon.venezia",
    "com.sec.android.app.samsungapps",
    "com.huawei.appmarket",
    "com.xiaomi.market",
    "com.xiaomi.mipicks",
    "com.oppo.market",
    "com.heytap.market",
    "com.bbk.appstore",
    "com.vivo.appstore",
    "com.oneplus.backuprestore",
    "com.google.android.apps.work.clouddpc",
];

fn permission_weight(permission: &str) -> f64 {
    match permission.strip_prefix("android.permission.") {
        Some(
            "READ_SMS" | "RECEIVE_SMS" | "READ_CALL_LOG" | "RECORD_AUDIO" | "CAMERA" | "ACCESS_BACKGROUND_LOCATION" | "PACKAGE_USAGE_STATS",
        ) => 1.0,
        Some(
            "ACCESS_FINE_LOCATION"
            | "READ_CONTACTS"
            | "SYSTEM_ALERT_WINDOW"
            | "REQUEST_INSTALL_PACKAGES"
            | "READ_PHONE_STATE"
            | "MANAGE_EXTERNAL_STORAGE",
        ) => 0.5,
        _ => 0.0,
    }
}

/// `/\b(system|service|update|updater|security|wi-?fi|sync|google|android|settings|battery|device|framework|core)\b/i`.
fn disguise_label(label: &str) -> bool {
    const WORDS: [&str; 15] = [
        "system",
        "service",
        "update",
        "updater",
        "security",
        "wifi",
        "wi-fi",
        "sync",
        "google",
        "android",
        "settings",
        "battery",
        "device",
        "framework",
        "core",
    ];
    // Without the `u` flag, case folding and `\b` are ASCII-only.
    let text = label.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    WORDS.iter().any(|w| {
        text.match_indices(w).any(|(at, _)| {
            let before = at == 0 || !word(bytes[at - 1]);
            let after = at + w.len() == bytes.len() || !word(bytes[at + w.len()]);
            before && after
        })
    })
}

fn system_namespace(id: &str) -> bool {
    ["com.android.", "com.google.android.", "android.", "com.samsung.android."].iter().any(|prefix| id.starts_with(prefix))
}

fn component_package(component: &str) -> &str {
    component.split('/').next().unwrap_or("")
}

pub fn is_sideloaded(p: &PackageInfo) -> bool {
    let installer = p.installer.as_ref().and_then(|i| i.as_deref()).unwrap_or("");
    p.system != Some(true) && !TRUSTED_INSTALLERS.contains(&installer)
}

pub fn android_heuristics<J: Js>(js: &J, a: &Artifacts, device: Option<&Device>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let set =
        |items: &Option<Vec<String>>| -> HashSet<String> { items.iter().flatten().map(|c| component_package(c).to_owned()).collect() };
    let (access, admins, listeners) = (set(&a.accessibility_services), set(&a.device_admins), set(&a.notification_listeners));

    // 1. Spyware capability profile on a sideloaded app.
    for p in a.packages.iter().flatten().filter(|p| is_sideloaded(p)) {
        let mut reasons: Vec<String> = Vec::new();
        let mut score = 0.0;
        if access.contains(&p.id) {
            score += 3.0;
            reasons.push("can read your screen (accessibility service)".to_owned());
        }
        if admins.contains(&p.id) {
            score += 3.0;
            reasons.push("resists removal (device admin)".to_owned());
        }
        if listeners.contains(&p.id) {
            score += 2.0;
            reasons.push("reads notifications from other apps".to_owned());
        }
        if p.launcher == Some(false) {
            score += 2.0;
            reasons.push("has no launcher icon".to_owned());
        }
        let perm_score: f64 = p.permissions.iter().flatten().map(|perm| permission_weight(perm)).sum();
        if perm_score >= 3.0 {
            reasons.push("holds SMS/call-log/microphone/camera/location permissions".to_owned());
        }
        score += perm_score.min(4.0);
        if let Some(label) = p.label.as_deref().filter(|l| !l.is_empty() && disguise_label(l)) {
            score += 1.0;
            reasons.push(format!("is named like a system component (\"{label}\")"));
        }
        if system_namespace(&p.id) {
            score += 2.0;
            reasons.push("uses a system-like package namespace without system app status".to_owned());
        }

        if score >= 4.0 {
            let active_control = access.contains(&p.id) || admins.contains(&p.id);
            let passive_source_only = !active_control && !listeners.contains(&p.id) && perm_score < 3.0 && score < 7.0;
            let high = score >= 7.0 && (active_control || (!listeners.contains(&p.id) && perm_score >= 3.0));
            let review = !active_control;
            let installer = p.installer.as_ref().and_then(|i| i.as_deref()).filter(|s| !s.is_empty()).unwrap_or("unknown");
            let shown = p.label.as_deref().unwrap_or(&p.id);
            let mut evidence = vec![("app_id".to_owned(), p.id.clone())];
            evidence.extend(reasons.iter().map(heuristic));
            let remediation = if passive_source_only {
                vec!["Check the app’s identity and installation source in Android Settings; a companion app may legitimately install its own plugins. Do not uninstall on provenance alone.".to_owned()]
            } else {
                let mut steps = vec![
                    "Verify the app and its publisher through the official app store or device manufacturer. A familiar name or installer is not proof of authenticity.".to_owned(),
                    "Review the app’s permissions and special access in Android Settings. If you recognize the app and need its features, keep the expected access; otherwise revoke unexpected access when safe.".to_owned(),
                ];
                if !review {
                    steps.push("If unexpected accessibility or device administration is enabled, seek trusted security advice promptly. If abuse or coercion is possible, make a safety plan before changing access.".to_owned());
                }
                steps
            };
            findings.push(Finding {
                id: if passive_source_only { format!("android.hygiene.unverified_install.{}", p.id) } else if review { format!("android.hygiene.capability_review.{}", p.id) } else { format!("android.spyware_profile.{}", p.id) },
                kind: if review { "hygiene" } else { "heuristic" }.to_owned(),
                severity: if high { "high" } else if passive_source_only { "low" } else { "medium" }.to_owned(),
                confidence: if active_control && high { "medium" } else { "low" }.to_owned(),
                title: if passive_source_only { format!("Review app installation source: {shown}") } else if review { format!("Review sensitive app access: {shown}") } else { format!("Review potentially intrusive app access: {shown}") },
                detail: format!("Reported installation source: {installer}. This source is not on the recognized store list; that is not proof of malware or of the publisher’s identity. The app {}. {}", reasons.join(", "), if passive_source_only { "Legitimate companion plugins may have these characteristics. Review the source and publisher without assuming infection." } else if review { "Companion apps may legitimately require notification access and sensitive permissions. These reported capabilities do not establish actual monitoring or infection; verify the app and whether you expect each permission." } else { "Accessibility or device administration can expose private information or give an app elevated control. Review promptly if unexpected; this heuristic alone does not establish infection." }),
                category: Some("unknown".to_owned()),
                evidence,
                remediation,
                ..Finding::default()
            });
        }
    }

    // 2. Implants staged where only a shell or an exploit can write.
    const STAGING: &str = "/data/local/tmp/";
    let staged: Vec<String> = a
        .processes
        .iter()
        .flatten()
        .filter_map(|p| p.path.as_deref().filter(|path| path.starts_with(STAGING)).map(|path| format!("{} @ {path}", p.name)))
        .chain(a.file_paths.iter().flatten().filter(|f| f.starts_with(STAGING)).cloned())
        .collect();
    if !staged.is_empty() {
        findings.push(Finding {
            id: "android.staged_binary".to_owned(),
            kind: "heuristic".to_owned(),
            severity: "high".to_owned(),
            confidence: "medium".to_owned(),
            title: "Program running from a temporary exploit staging folder".to_owned(),
            detail: "/data/local/tmp is where exploit chains (including Pegasus for Android and Predator's loader) drop their payloads. Ordinary apps cannot run from there.".to_owned(),
            category: Some("unknown".to_owned()),
            evidence: staged.into_iter().take(25).map(heuristic).collect(),
            remediation: remediation_for("unknown", "android", false),
            ..Finding::default()
        });
    }

    // 3. Hygiene: not compromise, but what makes compromise easier.
    let posture = a.posture.clone().unwrap_or_default();
    let mut hygiene = |id: &str, severity: &str, title: &str, detail: &str, fix: &str| {
        findings.push(Finding {
            id: format!("android.hygiene.{id}"),
            kind: "hygiene".to_owned(),
            severity: severity.to_owned(),
            confidence: "high".to_owned(),
            title: title.to_owned(),
            detail: detail.to_owned(),
            evidence: vec![("posture".to_owned(), id.to_owned())],
            remediation: vec![fix.to_owned()],
            ..Finding::default()
        });
    };
    if posture.rooted == Some(true) {
        hygiene(
            "rooted",
            "high",
            "Phone is rooted",
            "Root access removes Android's app isolation -- any app granted root can read everything.",
            "Unroot the phone, or reflash stock firmware if you didn't root it yourself.",
        );
    }
    if posture.selinux.as_deref().is_some_and(|mode| !mode.is_empty() && lower(js, mode) == "permissive") {
        hygiene(
            "selinux",
            "high",
            "SELinux is disabled",
            "Android's core security policy is in permissive mode, which exploits rely on.",
            "Reflash stock firmware.",
        );
    }
    if posture.bootloader_unlocked == Some(true) {
        hygiene(
            "bootloader",
            "medium",
            "Bootloader is unlocked",
            "Someone with brief physical access could install modified software.",
            "Relock the bootloader if you didn't unlock it intentionally.",
        );
    }
    if posture.play_protect == Some(Some(false)) {
        hygiene(
            "play_protect",
            "medium",
            "Google Play Protect is off",
            "Play Protect scans apps for known malware.",
            "Turn it on: Play Store > profile > Play Protect.",
        );
    }
    if posture.unknown_sources == Some(true) {
        hygiene(
            "unknown_sources",
            "low",
            "Apps can be installed from outside the store",
            "Sideloading is how most stalkerware gets installed.",
            "Revoke 'Install unknown apps' for every app in Settings > Apps > Special app access.",
        );
    }
    if posture.adb_enabled == Some(true) {
        hygiene(
            "adb",
            "low",
            "USB debugging is on",
            "Anyone with the phone and a cable can install apps silently.",
            "Turn off USB debugging in Developer options.",
        );
    }

    // 4. Patch age.
    if let Some(patch_text) = device.and_then(|d| d.security_patch.as_deref()).filter(|p| !p.is_empty()) {
        let patch = js.parse_date(patch_text);
        if !patch.is_nan() {
            let days = ((js.now_ms() - patch) / 86_400_000.0).floor();
            if days > 90.0 {
                let age = if days > 365.0 { "over a year".to_owned() } else { format!("{} months", js_num((days / 30.0).floor())) };
                findings.push(Finding {
                    id: "android.exposure.patch_age".to_owned(),
                    kind: "exposure".to_owned(),
                    severity: if days > 365.0 { "high" } else { "medium" }.to_owned(),
                    confidence: "high".to_owned(),
                    title: format!("Security patch is {age} old"),
                    detail: format!("This phone's last security patch is from {patch_text}. Mercenary spyware is routinely delivered through Android and Chrome flaws that have since been patched."),
                    evidence: vec![("version".to_owned(), format!("security_patch {patch_text}"))],
                    remediation: vec!["Install all pending system updates. If the phone no longer receives updates, consider replacing it -- especially if you may be a target.".to_owned()],
                    ..Finding::default()
                });
            }
        }
    }

    findings
}

// ---- iOS -----------------------------------------------------------------------------------------

const SYSTEM_PREFIXES: [&str; 13] = [
    "/System/",
    "/usr/",
    "/sbin/",
    "/bin/",
    "/Applications/",
    "/Developer/",
    "/AppleInternal/",
    "/Library/Apple/",
    "/private/preboot/",
    "/private/var/containers/Bundle/Application/",
    "/var/containers/Bundle/Application/",
    "/private/var/staged_system_apps/",
    "/var/staged_system_apps/",
];

/// Where implants have actually been found persisting (Kaspersky, Amnesty, Citizen Lab).
const HOT_PREFIXES: [&str; 6] = ["/private/var/db/", "/private/var/tmp/", "/private/var/root/", "/var/db/", "/var/tmp/", "/var/root/"];

fn is_system_path(path: &str) -> bool {
    SYSTEM_PREFIXES.iter().any(|p| path.starts_with(p))
}

fn is_hot_path(path: &str) -> bool {
    HOT_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// `name.startsWith("com.apple.") || /^[a-z]{3,}d$/.test(name)`.
fn looks_like_apple_daemon(name: &str) -> bool {
    name.starts_with("com.apple.") || (name.len() >= 4 && name.ends_with('d') && name.bytes().all(|b| b.is_ascii_lowercase()))
}

const EXPLOIT_SURFACE: [&str; 12] = [
    "IMTranscoderAgent",
    "MessagesBlastDoorService",
    "BlastDoor",
    "imagent",
    "IMDPersistenceAgent",
    "identityservicesd",
    "mediaserverd",
    "mediaparserd",
    "ImageIOXPCService",
    "CommCenter",
    "WhatsApp",
    "com.apple.WebKit.WebContent",
];
/// WebContent and WhatsApp crash for ordinary reasons constantly; they only count in numbers.
const NOISY: [&str; 2] = ["com.apple.WebKit.WebContent", "WhatsApp"];
const MEMORY_EXCEPTIONS: [&str; 6] =
    ["EXC_BAD_ACCESS", "KERN_INVALID_ADDRESS", "KERN_PROTECTION_FAILURE", "EXC_GUARD", "SIGSEGV", "SIGBUS"];

pub fn ios_heuristics(a: &Artifacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let plural = |n: usize| if n == 1 { "" } else { "es" };
    let unknown = || remediation_for("unknown", "ios", false);

    // 1. Processes that delayed shutdown from outside the OS image.
    let delays: Vec<_> = a.shutdown_delays.iter().flatten().filter(|d| !d.path.is_empty() && !is_system_path(&d.path)).collect();
    if !delays.is_empty() {
        let hot = delays.iter().any(|d| is_hot_path(&d.path));
        findings.push(Finding {
            id: "ios.persistence.shutdown".to_owned(),
            kind: "heuristic".to_owned(),
            severity: if hot { "high" } else { "medium" }.to_owned(),
            confidence: if hot { "medium" } else { "low" }.to_owned(),
            title: if hot { "Hidden process stalled your last restart" } else { "Unusual process stalled your last restart" }.to_owned(),
            detail: format!(
                "{} process{} running from outside iOS's sealed system and app locations kept the phone from shutting down cleanly. {}",
                delays.len(),
                plural(delays.len()),
                if hot {
                    "Some ran from system folders where Pegasus, Predator and Reign were found hiding -- the shutdown.log method Kaspersky published in 2024."
                } else {
                    "This is how unknown implants have been spotted before, though some jailbreak and enterprise tools do it too."
                }
            ),
            category: Some("unknown".to_owned()),
            evidence: delays
                .iter()
                .take(25)
                .map(|d| {
                    let repeated = d.count.as_deref().filter(|count| count.parse::<f64>().is_ok_and(|n| n > 1.0));
                    heuristic(format!("shutdown delay: {}{}", d.path, repeated.map_or_else(String::new, |count| format!(" (x{count})"))))
                })
                .collect(),
            remediation: unknown(),
            references: Some(vec!["https://securelist.com/shutdown-log-lightweight-ios-malware-detection-method/111734/".to_owned()]),
            ..Finding::default()
        });
    }

    // 2. Running processes from outside the OS image.
    let strays: Vec<(&str, &str)> = a
        .processes
        .iter()
        .flatten()
        .filter_map(|p| p.path.as_deref().filter(|path| path.starts_with('/') && !is_system_path(path)).map(|path| (p.name.as_str(), path)))
        .collect();
    if !strays.is_empty() {
        let hot = strays.iter().any(|(_, path)| is_hot_path(path));
        findings.push(Finding {
            id: "ios.persistence.process".to_owned(),
            kind: "heuristic".to_owned(),
            severity: if hot { "high" } else { "medium" }.to_owned(),
            confidence: if hot { "medium" } else { "low" }.to_owned(),
            title: if hot { "Process running from a known implant hiding place" } else { "Process running from an unusual location" }
                .to_owned(),
            detail: format!(
                "{} running process{} came from outside iOS's system volume and App Store bundles.",
                strays.len(),
                plural(strays.len())
            ),
            category: Some("unknown".to_owned()),
            evidence: strays.iter().take(25).map(|(name, path)| heuristic(format!("{name} @ {path}"))).collect(),
            remediation: unknown(),
            ..Finding::default()
        });
    }

    // 3. Apple-daemon look-alikes living outside Apple's locations.
    let mut seen = HashSet::new();
    let mimics: Vec<String> = strays
        .iter()
        .copied()
        .chain(delays.iter().map(|d| (basename(&d.path).unwrap_or(""), d.path.as_str())))
        .filter(|(name, _)| !name.is_empty() && looks_like_apple_daemon(name))
        .map(|(name, path)| format!("{name} @ {path}"))
        .filter(|value| seen.insert(value.clone()))
        .collect();
    if !mimics.is_empty() {
        findings.push(Finding {
            id: "ios.mimicry".to_owned(),
            kind: "heuristic".to_owned(),
            severity: "high".to_owned(),
            confidence: "medium".to_owned(),
            title: "Process disguised as an Apple system service".to_owned(),
            detail: "A process is named like an Apple daemon but does not live where Apple's daemons live. Mercenary implants have used exactly this disguise (e.g. Pegasus's \"roleaccountd\").".to_owned(),
            category: Some("unknown".to_owned()),
            evidence: mimics.into_iter().take(25).map(heuristic).collect(),
            remediation: unknown(),
            ..Finding::default()
        });
    }

    // 4. Crash clusters in the zero-click attack surface.
    let surface: Vec<_> = a.crashes.iter().flatten().filter(|c| EXPLOIT_SURFACE.contains(&c.process.as_str())).collect();
    let meaningful: Vec<_> = surface.iter().filter(|c| !NOISY.contains(&c.process.as_str())).collect();
    let noisy = surface.len() - meaningful.len();
    let memory = meaningful
        .iter()
        .filter(|c| c.exception.as_deref().is_some_and(|e| !e.is_empty() && MEMORY_EXCEPTIONS.iter().any(|m| e.contains(m))))
        .count();
    if meaningful.len() >= 2 || noisy >= 5 || memory >= 1 {
        let strong = memory >= 2 || meaningful.len() >= 4;
        findings.push(Finding {
            id: "ios.exploit_residue".to_owned(),
            kind: "heuristic".to_owned(),
            severity: if strong { "high" } else { "medium" }.to_owned(),
            confidence: "low".to_owned(),
            title: "Crash pattern consistent with a zero-click exploit attempt".to_owned(),
            detail: "Apps that process incoming messages, images and web content crashed in a pattern similar to what FORCEDENTRY and BLASTPASS left behind. Crashes happen for ordinary reasons too, so this is a lead for a specialist, not a diagnosis.".to_owned(),
            category: Some("unknown".to_owned()),
            evidence: surface
                .iter()
                .take(25)
                .map(|c| {
                    let exception = c.exception.as_deref().filter(|e| !e.is_empty()).map_or_else(String::new, |e| format!(" ({e})"));
                    let ts = c.ts.as_deref().filter(|t| !t.is_empty()).map_or_else(String::new, |t| format!(" at {t}"));
                    heuristic(format!("{}{exception}{ts}", c.process))
                })
                .collect(),
            remediation: unknown(),
            references: Some(vec!["https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/".to_owned()]),
            ..Finding::default()
        });
    }

    findings
}

// ---- iOS exposure --------------------------------------------------------------------------------

struct Chain {
    name: &'static str,
    /// Spyware the chain was used to install, when the investigators named it.
    family: Option<&'static str>,
    cves: &'static [&'static str],
    /// iOS major and the first fixed version on that branch.
    fixed: &'static [(u32, &'static str)],
    reference: &'static str,
}

/// Only chains whose fixed versions are in Apple's own advisories, per iOS branch.
const CHAINS: [Chain; 8] = [
    Chain { name: "FORCEDENTRY", family: Some("Pegasus"), cves: &["CVE-2021-30860"], fixed: &[(12, "12.5.5"), (14, "14.8")], reference: "https://citizenlab.ca/2021/09/forcedentry-nso-group-imessage-zero-click-exploit-captured-in-the-wild/" },
    Chain { name: "Operation Triangulation", family: Some("Triangulation"), cves: &["CVE-2023-32434", "CVE-2023-32435"], fixed: &[(15, "15.7.7"), (16, "16.5.1")], reference: "https://securelist.com/operation-triangulation/109842/" },
    Chain { name: "BLASTPASS", family: Some("Pegasus"), cves: &["CVE-2023-41064", "CVE-2023-41061"], fixed: &[(15, "15.7.9"), (16, "16.6.1")], reference: "https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/" },
    Chain { name: "Predator exploit chain (2023)", family: Some("Predator"), cves: &["CVE-2023-41991", "CVE-2023-41992", "CVE-2023-41993"], fixed: &[(16, "16.7"), (17, "17.0.1")], reference: "https://citizenlab.ca/2023/09/predator-in-the-wires-ahmed-eltantawy-targeted-with-predator-spyware-after-announcing-presidential-ambitions/" },
    Chain { name: "Graphite iMessage zero-click", family: Some("Graphite"), cves: &["CVE-2025-43200"], fixed: &[(18, "18.3.1")], reference: "https://citizenlab.ca/2025/06/first-forensic-confirmation-of-paragons-ios-mercenary-spyware-finds-journalists-targeted/" },
    Chain { name: "Pegasus iMessage zero-click (Serbia)", family: Some("Pegasus"), cves: &[], fixed: &[(18, "18.4.1")], reference: "https://citizenlab.ca/research/pegasus-spyware-infection-of-serbian-activist/" },
    Chain { name: "ImageIO DNG zero-click", family: None, cves: &["CVE-2025-43300"], fixed: &[(15, "15.8.5"), (16, "16.7.12"), (18, "18.6.2")], reference: "https://securityaffairs.com/182283/security/apple-backports-fix-for-actively-exploited-cve-2025-43300.html" },
    Chain { name: "CoreGraphics zero-day (2026)", family: None, cves: &["CVE-2026-86950"], fixed: &[(26, "26.7.1")], reference: "https://support.apple.com/en-us/149226" },
];

const MIN_SUPPORTED_MAJOR: f64 = 18.0;

/// `v?.trim().match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/)` as three numbers.
pub fn parse_version(version: Option<&str>) -> Option<[f64; 3]> {
    let mut rest = js_trim(version?);
    let mut out = [0.0; 3];
    for (index, slot) in out.iter_mut().enumerate() {
        if index > 0 {
            match rest.strip_prefix('.').filter(|after| after.starts_with(|c: char| c.is_ascii_digit())) {
                Some(after) => rest = after,
                None => break,
            }
        }
        let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if digits == 0 {
            return None;
        }
        *slot = rest[..digits].parse().unwrap_or(f64::INFINITY);
        rest = &rest[digits..];
    }
    Some(out)
}

pub fn compare_versions(a: &[f64; 3], b: &[f64; 3]) -> f64 {
    a.iter().zip(b).find(|(x, y)| x != y).map_or(0.0, |(x, y)| x - y)
}

pub fn ios_exposure<J: Js>(js: &J, device: Option<&Device>) -> Vec<Finding> {
    let os_version = device.and_then(|d| d.os_version.as_deref());
    let Some(version) = parse_version(os_version) else { return Vec::new() };
    let os_version = os_version.unwrap_or("");
    let mut findings = Vec::new();
    for chain in &CHAINS {
        let Some(fixed) = chain.fixed.iter().find(|(major, _)| f64::from(*major) == version[0]).map(|(_, fixed)| *fixed) else { continue };
        if parse_version(Some(fixed)).is_none_or(|fixed| compare_versions(&version, &fixed) >= 0.0) {
            continue;
        }
        let cves = if chain.cves.is_empty() { String::new() } else { format!(" ({})", chain.cves.join(", ")) };
        let purpose = chain.family.map_or_else(|| "against targeted individuals".to_owned(), |family| format!("to install {family}"));
        findings.push(Finding {
            id: format!("ios.exposure.{}", underscore_runs(&lower(js, chain.name))),
            kind: "exposure".to_owned(),
            severity: "high".to_owned(),
            confidence: "high".to_owned(),
            title: format!("iOS {os_version} is open to {}", chain.name),
            detail: format!("{}{cves} was used in the wild {purpose}. Apple fixed it in iOS {fixed} on this branch. This doesn't mean the phone was attacked -- it means it still could be.", chain.name),
            family: chain.family.map(str::to_owned),
            evidence: vec![("version".to_owned(), format!("iOS {os_version} < {fixed}"))],
            remediation: vec!["Update iOS now (Settings > General > Software Update).".to_owned(), "If you may be a target, also turn on Lockdown Mode.".to_owned()],
            references: Some(vec![chain.reference.to_owned()]),
            ..Finding::default()
        });
    }
    if version[0] < MIN_SUPPORTED_MAJOR {
        findings.push(Finding {
            id: "ios.exposure.unsupported_branch".to_owned(),
            kind: "exposure".to_owned(),
            severity: "medium".to_owned(),
            confidence: "high".to_owned(),
            title: format!("iOS {} no longer gets every security fix", js_num(version[0])),
            detail: "Apple ships most exploit fixes only to current iOS versions. Older lines get selective backports at best.".to_owned(),
            evidence: vec![("version".to_owned(), format!("iOS {os_version}"))],
            remediation: vec!["Update to the newest iOS your phone supports. If it can't move past this version, consider a newer phone if you may be targeted.".to_owned()],
            ..Finding::default()
        });
    }
    findings
}

// ---- links ---------------------------------------------------------------------------------------

const SHORTENERS: [&str; 13] = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "t.ly",
    "s.id",
    "tiny.cc",
];

/// Suspicious-link heuristics, for links that match no published indicator.
pub fn link_heuristics<J: Js>(js: &J, urls: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for url in urls.iter().take(50) {
        let Some(host) = host_of(js, url) else { continue };
        let mut reasons: Vec<&str> = Vec::new();
        let mut severity = "low";
        if is_ipv4(&host) {
            reasons.push("points at a raw IP address instead of a name");
            severity = "medium";
        }
        if host.split('.').any(|label| label.starts_with("xn--")) {
            reasons.push("uses look-alike international characters (punycode)");
            severity = "medium";
        }
        // /^[a-z][a-z0-9+.-]*:\/\/[^/]*@/i
        if scheme_prefix(url).is_some_and(|end| url[end..].split('/').next().is_some_and(|authority| authority.contains('@'))) {
            reasons.push("hides its real destination after an @");
            severity = "medium";
        }
        if SHORTENERS.contains(&host.as_str()) {
            reasons.push("is a shortened link that hides where it goes");
        }
        if host.split('.').count() >= 5 {
            reasons.push("has an unusually deep chain of subdomains");
        }
        if reasons.is_empty() {
            continue;
        }
        findings.push(Finding {
            id: format!("link.shape.{host}"),
            kind: "heuristic".to_owned(),
            severity: severity.to_owned(),
            confidence: "low".to_owned(),
            title: format!("Suspicious link: {host}"),
            detail: format!("This link {}. It isn't on any spyware list, but these are tricks used to deliver one-click spyware.", reasons.join(", ")),
            category: Some("unknown".to_owned()),
            evidence: vec![("url".to_owned(), url.clone())],
            remediation: vec!["Don't open it on your phone. If it arrived unexpectedly, especially with urgent wording, keep the message and ask a specialist.".to_owned()],
            ..Finding::default()
        });
    }
    findings
}
