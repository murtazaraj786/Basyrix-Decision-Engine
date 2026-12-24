//! Plans: what each tier sees, never what each tier is protected by. A port of
//! `services/spyshield-api/src/entitlements.ts`.
//!
//! Every scan runs every detector for every account. Plan gating is applied afterwards, to the
//! output only, and it hides detail, never the verdict.

use basyrix_auth::permissions::has_business_access;

use crate::catalog::FREE_FEED_IDS;
use crate::detect::remediation::HELPLINE;
use crate::val::{s, Builder, Val};

pub fn plan_for(roles: &[String]) -> &'static str {
    if has_business_access(roles) {
        "enterprise"
    } else if roles.iter().any(|r| r == "spyshield_pro") {
        "pro"
    } else {
        "free"
    }
}

const FREE: &str = r#"{"all_families":false,"unknown_heuristics":false,"anti_malware":false,"history_limit":3,"retrohunt_detail":false,"fleet":false,"secops":false,"godseye":false}"#;
const PRO: &str = r#"{"all_families":true,"unknown_heuristics":true,"anti_malware":true,"history_limit":null,"retrohunt_detail":true,"fleet":false,"secops":false,"godseye":false}"#;
const ENTERPRISE: &str = r#"{"all_families":true,"unknown_heuristics":true,"anti_malware":true,"history_limit":null,"retrohunt_detail":true,"fleet":true,"secops":true,"godseye":true}"#;

/// `JSON.stringify(ENTITLEMENTS[plan])`.
pub fn entitlements(plan: &str) -> &'static str {
    match plan {
        "enterprise" => ENTERPRISE,
        "pro" => PRO,
        _ => FREE,
    }
}

/// `JSON.stringify(ENTITLEMENTS)`.
pub fn all_entitlements() -> String {
    format!(r#"{{"free":{FREE},"pro":{PRO},"enterprise":{ENTERPRISE}}}"#)
}

/// `ENTITLEMENTS[plan].history_limit ?? 200`.
pub fn history_limit(plan: &str) -> i64 {
    if plan == "free" {
        3
    } else {
        200
    }
}

// Permission/administrator reviews must not be concealed behind the generic spyware message.
fn free_can_see(f: &Val) -> bool {
    match f.str_of("kind") {
        Some("exposure" | "hygiene") => true,
        Some("ioc") => FREE_FEED_IDS.contains(&f.str_of("feed").unwrap_or("")),
        _ => f.str_of("id").is_some_and(|id| {
            id.starts_with("ios.persistence.") || id.starts_with("link.shape.") || id.starts_with("android.spyware_profile.")
        }),
    }
}

fn locked_title(f: &Val) -> &'static str {
    match f.str_of("category") {
        Some("mercenary") => "Mercenary spyware indicators found",
        Some("state" | "apt") => "Nation-state spyware indicators found",
        Some("stalkerware") => "Stalkerware found",
        Some("monitoring") => "Monitoring app found",
        Some("forensic") => "Forensic extraction traces found",
        Some("commodity") => "Malware found",
        Some("adtech") => "Contact with a spyware ad-targeting network",
        _ if f.str_of("kind") == Some("heuristic") => "Suspicious activity found",
        _ => "Spyware indicators found",
    }
}

fn lock(f: &Val) -> Val {
    let copy = |key: &str| f.get(key).cloned();
    let head = Builder::new()
        .opt("id", copy("id"))
        .opt("kind", copy("kind"))
        .opt("severity", copy("severity"))
        .opt("confidence", copy("confidence"))
        .opt("category", copy("category"))
        .put("locked", Val::Bool(true))
        .put("title", s(locked_title(f)));
    if f.str_of("category") == Some("commodity") {
        // Known malware: which app to remove and how is safety guidance, so it stays visible.
        return head
            .put("detail", s("Basyrix Shield found known malware. The steps below are what to do now; which malware family it is and the exact evidence are in Basyrix Shield Pro."))
            .put("evidence", Val::Arr(f.arr_of("evidence").iter().filter(|e| e.str_of("type") == Some("app_id")).cloned().collect()))
            .opt("remediation", copy("remediation"))
            .done();
    }
    let urgent = matches!(f.str_of("severity"), Some("critical" | "high"));
    // Safety guidance is never paywalled.
    let remediation = if urgent {
        vec![
            s("Do not factory-reset the phone yet -- that destroys the evidence needed to confirm the infection."),
            s(format!("Free, confidential help for journalists, activists and civil society: {HELPLINE}")),
            s("Until it is checked, move sensitive conversations to a different device."),
        ]
    } else {
        vec![s("Upgrade to see what was found and how to remove it.")]
    };
    head.put("detail", s("Basyrix Shield found this on your device. Which spyware it is, the exact evidence and the full recovery steps are in Basyrix Shield Pro."))
        .put("evidence", Val::Arr(Vec::new()))
        .put("remediation", Val::Arr(remediation))
        .done()
}

/// `applyPlan(result, plan)`: `{ ...result, [findings], plan, locked_count }`.
pub fn apply_plan(result: &Val, plan: &str) -> Val {
    let mut out = result.clone();
    let mut locked = 0;
    if plan == "free" {
        let findings = result
            .arr_of("findings")
            .iter()
            .map(|f| {
                if free_can_see(f) {
                    f.clone()
                } else {
                    locked += 1;
                    lock(f)
                }
            })
            .collect();
        out.set("findings", Val::Arr(findings));
    }
    out.set("plan", s(plan));
    out.set("locked_count", Val::Num(locked.to_string()));
    out
}
