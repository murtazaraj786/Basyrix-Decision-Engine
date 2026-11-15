//! Known-threat detection: a port of `detect/ioc.ts`. Every artifact the device reported is
//! checked against every published indicator, and there is one finding per (feed, family) with
//! all matching evidence attached.

use std::collections::{HashMap, HashSet};

use super::remediation::remediation_for;
use crate::iocs::{IocHit, IocIndex};
use crate::js::{lower, Js};
use crate::text::{basename, scheme_prefix, underscore_runs};
use crate::types::{Artifacts, Finding};

/// Indicator types that, on their own, can collide with something legitimate.
const WEAK_TYPES: [&str; 3] = ["process", "file_name", "email"];

pub fn match_iocs<J: Js>(js: &J, index: &IocIndex, a: &Artifacts, platform: &str) -> Vec<Finding> {
    let mut hits: Vec<IocHit> = Vec::new();
    let h = &mut hits;
    fn each<T>(items: &Option<Vec<T>>) -> &[T] {
        items.as_deref().unwrap_or(&[])
    }

    for d in each(&a.domains) {
        index.lookup_domain(js, d, h);
    }
    for u in each(&a.urls) {
        index.lookup(js, "url", u, h);
        if let Some(host) = host_of(js, u) {
            if is_ipv4(&host) {
                index.lookup(js, "ipv4", &host, h);
            } else {
                index.lookup_domain(js, &host, h);
            }
        }
    }
    for ip in each(&a.ips) {
        index.lookup(js, "ipv4", ip, h);
    }
    for e in each(&a.emails) {
        index.lookup(js, "email", e, h);
    }
    for p in each(&a.processes) {
        index.lookup(js, "process", &p.name, h);
        if let Some(path) = p.path.as_deref().filter(|path| !path.is_empty()) {
            index.lookup_path(js, path, h);
        }
    }
    for d in each(&a.shutdown_delays) {
        index.lookup_path(js, &d.path, h);
        if let Some(base) = basename(&d.path) {
            index.lookup(js, "process", base, h);
        }
    }
    for c in each(&a.crashes) {
        index.lookup(js, "process", &c.process, h);
    }
    for p in each(&a.file_paths) {
        index.lookup_path(js, p, h);
    }
    for n in each(&a.file_names) {
        index.lookup(js, "file_name", n, h);
    }
    for hash in each(&a.file_hashes) {
        index.lookup(js, "sha256", hash, h);
    }
    for p in each(&a.profiles) {
        index.lookup(js, "profile_id", p, h);
    }
    for p in each(&a.android_properties) {
        index.lookup(js, "android_property", p, h);
    }
    for pkg in each(&a.packages) {
        index.lookup(js, "app_id", &pkg.id, h);
        for c in each(&pkg.cert_sha1) {
            index.lookup(js, "cert_sha1", c, h);
        }
        for c in each(&pkg.cert_sha256) {
            index.lookup(js, "cert_sha256", c, h);
        }
        if let Some(apk) = pkg.apk_sha256.as_deref().filter(|apk| !apk.is_empty()) {
            index.lookup(js, "sha256", apk, h);
        }
    }

    // Groups in the order their first hit arrived, as a JavaScript Map keeps them.
    let mut order: HashMap<(usize, String, bool), usize> = HashMap::new();
    let mut groups: Vec<Vec<IocHit>> = Vec::new();
    for hit in hits {
        let key = (hit.feed, hit.family.clone(), hit.watchware);
        match order.get(&key) {
            Some(position) => groups[*position].push(hit),
            None => {
                order.insert(key, groups.len());
                groups.push(vec![hit]);
            }
        }
    }

    groups
        .into_iter()
        .map(|group| {
            let first = &group[0];
            let feed = &index.feeds[first.feed].def;
            let mut seen = HashSet::new();
            let evidence: Vec<(String, String)> = group
                .iter()
                .filter(|hit| seen.insert((hit.kind.as_str(), hit.value.as_str())))
                .map(|hit| (hit.kind.clone(), hit.value.clone()))
                .collect();
            let strong = evidence.iter().any(|e| !WEAK_TYPES.contains(&e.0.as_str()));
            let category = if first.watchware { "monitoring" } else { feed.category.as_str() };
            let (severity, confidence) = rate(category, strong);
            // MVT feeds each describe one campaign but name its malware object inconsistently;
            // the catalog's name is the clean one. Only the stalkerware feed carries many
            // families, so only there is the STIX name used.
            let family_label = if feed.id == "stalkerware" { first.family.as_str() } else { feed.name.as_str() };
            Finding {
                id: format!("ioc.{}.{}", feed.id, slug(js, &first.family)),
                kind: "ioc".to_owned(),
                severity: severity.to_owned(),
                confidence: confidence.to_owned(),
                title: title_for(category, family_label),
                detail: detail_for(category, family_label, feed.operator.as_deref(), evidence.len(), strong),
                feed: Some(feed.id.clone()),
                family: Some(family_label.to_owned()),
                operator: feed.operator.clone().filter(|operator| !operator.is_empty()),
                category: Some(category.to_owned()),
                evidence,
                remediation: remediation_for(category, platform, first.watchware),
                references: Some(feed.references.clone()),
            }
        })
        .collect()
}

fn rate(category: &str, strong: bool) -> (&'static str, &'static str) {
    match category {
        "mercenary" | "state" | "apt" | "surveillanceware" => {
            if strong {
                ("critical", "high")
            } else {
                ("high", "medium")
            }
        }
        "forensic" | "stalkerware" | "commodity" => ("high", if strong { "high" } else { "medium" }),
        // Reaching a targeting ad server is something millions of uninfected phones did. It makes
        // a scan "suspicious", never "compromised".
        "adtech" => ("medium", "low"),
        _ => ("medium", if strong { "high" } else { "medium" }),
    }
}

fn title_for(category: &str, family: &str) -> String {
    match category {
        "mercenary" => format!("{family} mercenary spyware indicators found"),
        "state" => format!("{family} state surveillance indicators found"),
        "apt" => format!("{family} nation-state exploit indicators found"),
        "forensic" => format!("Traces of {family} found"),
        "stalkerware" => format!("Stalkerware found: {family}"),
        "monitoring" => format!("Monitoring app found: {family}"),
        "commodity" => format!("{family} malware found"),
        "adtech" => format!("Contact with a spyware ad-targeting network ({family})"),
        _ => format!("{family} surveillanceware indicators found"),
    }
}

fn detail_for(category: &str, family: &str, operator: Option<&str>, n: usize, strong: bool) -> String {
    let who = operator.filter(|o| !o.is_empty()).map_or_else(String::new, |o| format!(" ({o})"));
    let what = format!(
        "{n} artifact{} on this device match{} indicators published by the researchers who investigated {family}{who}.",
        if n == 1 { "" } else { "s" },
        if n == 1 { "es" } else { "" }
    );
    let caveat = if strong {
        ""
    } else {
        " These are name-only matches, which can occasionally collide with legitimate software, so treat this as a strong lead rather than proof."
    };
    match category {
        "monitoring" => format!("{what} This is a known monitoring/parental-control app.{caveat}"),
        "adtech" => format!("{what} This network served ads that screened phones and delivered zero-click spyware (Candiru) to the ones it picked. It also showed ordinary ads to millions of phones, so this means your phone saw one of its ads, not that it was infected. Check the other findings: spyware servers or exploit crashes alongside this are what would point to an infection."),
        _ => format!("{what}{caveat}"),
    }
}

/// The host a link points at, through the runtime's URL parser.
pub fn host_of<J: Js>(js: &J, url: &str) -> Option<String> {
    let parsed = if scheme_prefix(url).is_some() { js.url(url) } else { js.url(&format!("http://{url}")) }?;
    // hostname.replace(/^\[|\]$/g, "")
    let host = parsed.hostname.strip_prefix('[').unwrap_or(&parsed.hostname);
    let host = host.strip_suffix(']').unwrap_or(host);
    (!host.is_empty()).then(|| host.to_owned())
}

/// `/^(\d{1,3})(\.\d{1,3}){3}$/.test(host)` and every octet at most 255.
pub fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n <= 255))
}

/// `s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "")`.
pub fn slug<J: Js>(js: &J, text: &str) -> String {
    let runs = underscore_runs(&lower(js, text));
    let trimmed = runs.strip_prefix('_').unwrap_or(&runs);
    trimmed.strip_suffix('_').unwrap_or(trimmed).to_owned()
}
