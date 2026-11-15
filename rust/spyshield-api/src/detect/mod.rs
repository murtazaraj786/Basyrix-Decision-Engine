//! Detection: a port of `services/spyshield-api/src/detect/`. Runs every detector and always
//! returns the full result; plan gating happens afterwards, on output (`entitlements.rs`).

pub mod heuristics;
pub mod ioc;
pub mod remediation;

use std::collections::HashSet;

use crate::iocs::IocIndex;
use crate::js::Js;
use crate::types::{DetectionResult, Finding, ScanSubmission};

const SEVERITY_ORDER: [&str; 5] = ["critical", "high", "medium", "low", "info"];

fn severity_rank(severity: &str) -> i64 {
    // indexOf: -1 for a severity that is not in the list.
    SEVERITY_ORDER.iter().position(|s| *s == severity).map_or(-1, |p| p as i64)
}

fn severity_score(severity: &str) -> i64 {
    match severity {
        "critical" => 100,
        "high" => 40,
        "medium" => 15,
        "low" => 5,
        _ => 0,
    }
}

/// `extra` carries findings from the malware table (`malware.rs`).
pub fn detect<J: Js>(js: &J, sub: &ScanSubmission, index: &IocIndex, extra: Vec<Finding>) -> DetectionResult {
    let a = &sub.artifacts;
    let mut findings = ioc::match_iocs(js, index, a, &sub.platform);
    findings.extend(extra);
    if sub.platform == "ios" {
        findings.extend(heuristics::ios_heuristics(a));
        findings.extend(heuristics::ios_exposure(js, sub.device.as_ref()));
    } else {
        findings.extend(heuristics::android_heuristics(js, a, sub.device.as_ref()));
    }
    if let Some(urls) = a.urls.as_ref().filter(|urls| !urls.is_empty()) {
        // A link that already matched a published indicator doesn't also need a "looks odd" warning.
        let matched: HashSet<String> =
            findings.iter().filter(|f| f.kind == "ioc").flat_map(|f| f.evidence.iter().map(|e| e.1.clone())).collect();
        findings.extend(heuristics::link_heuristics(js, urls).into_iter().filter(|f| !f.evidence.iter().any(|e| matched.contains(&e.1))));
    }

    findings.sort_by_key(|f| severity_rank(&f.severity));
    let verdict = verdict_of(&findings);
    DetectionResult {
        verdict,
        score: findings.iter().map(|f| severity_score(&f.severity)).sum::<i64>().min(100),
        summary: summary_of(verdict, &findings),
        findings,
        feeds_version: index.version.clone(),
        indicators_checked: index.total,
    }
}

pub fn verdict_of(findings: &[Finding]) -> &'static str {
    let serious = |f: &Finding| f.severity == "critical" || f.severity == "high";
    let mut iocs = findings.iter().filter(|f| f.kind == "ioc").peekable();
    let any_ioc = iocs.peek().is_some();
    if iocs.any(|f| f.category.as_deref() != Some("monitoring") && f.confidence == "high" && serious(f)) {
        return "compromised";
    }
    if any_ioc || findings.iter().any(|f| f.kind == "heuristic" && f.severity != "low" && f.severity != "info") {
        return "suspicious";
    }
    if findings.iter().any(|f| matches!(f.kind.as_str(), "exposure" | "hygiene" | "heuristic") && f.severity != "info") {
        return "at_risk";
    }
    "clean"
}

fn summary_of(verdict: &str, findings: &[Finding]) -> String {
    match verdict {
        "compromised" => if is_malware_only(findings) {
            "Something on this device matches known malware. Follow the steps below before doing anything else."
        } else {
            "This device matches published indicators of a known spyware infection. Follow the steps below before doing anything else."
        }
        .to_owned(),
        "suspicious" => "Basyrix Shield found signs that need a closer look. They aren't proof of infection on their own.".to_owned(),
        "at_risk" => format!(
            "No known spyware or malware found, but {} weakness{} could make an attack easier.",
            findings.len(),
            if findings.len() == 1 { "" } else { "es" }
        ),
        _ => "No known spyware, malware or suspicious activity found in what this scan could see.".to_owned(),
    }
}

/// True when every serious known-threat hit is commodity malware rather than spyware.
pub fn is_malware_only(findings: &[Finding]) -> bool {
    let mut serious = findings.iter().filter(|f| f.kind == "ioc" && (f.severity == "critical" || f.severity == "high")).peekable();
    serious.peek().is_some() && serious.all(|f| f.category.as_deref() == Some("commodity"))
}
