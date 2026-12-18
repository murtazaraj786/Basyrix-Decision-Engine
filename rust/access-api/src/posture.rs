//! SecOps identity posture for Microsoft 365 / Entra and MSSP delegated access.
//!
//! Input is a point-in-time identity snapshot pushed by a collector or exported by the customer
//! (no live Graph connection is made here). Output is a list of findings, each also expressed as
//! a SecOps generic-ingest event so it can be promoted to a situation by `secops-data`.
use crate::catalog::catalogue;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoleHold {
    pub name: String,
    pub assignment: String,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct User {
    pub id: String,
    pub upn: String,
    pub kind: String,
    pub enabled: bool,
    /// `None` = the source could not say. Unknown is never reported as missing.
    pub mfa_registered: Option<bool>,
    pub last_sign_in_days: Option<i64>,
    pub roles: Vec<RoleHold>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CaPolicy {
    pub id: String,
    pub name: String,
    pub state: String,
    pub requires_mfa: bool,
    pub blocks_legacy_auth: bool,
    pub applies_to: String,
    pub excluded_user_ids: Vec<String>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GdapRel {
    pub id: String,
    pub customer: String,
    pub status: String,
    pub expires_in_days: Option<i64>,
    pub auto_extend: bool,
    pub roles: Vec<String>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct App {
    pub id: String,
    pub name: String,
    pub secret_expires_in_days: Option<i64>,
    pub permissions: Vec<String>,
    pub owner_count: Option<u32>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Snapshot {
    pub tenant: String,
    pub users: Vec<User>,
    pub conditional_access: Vec<CaPolicy>,
    pub gdap: Vec<GdapRel>,
    pub apps: Vec<App>,
    /// customer -> GDAP roles the published blueprint approves.
    pub expected: BTreeMap<String, Vec<String>>,
    /// customer -> Azure role definition IDs the published blueprint approves.
    pub expected_azure: BTreeMap<String, Vec<String>>,
    pub lighthouse: Vec<LhReg>,
    /// Tenants CIPP manages.
    pub cipp_tenants: Vec<String>,
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LhReg {
    pub subscription: String,
    pub customer: String,
    pub offer: String,
    pub role_definition_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    pub subject: String,
    pub technique: &'static str,
}
const HIGH_APP_PERMS: &[&str] = &[
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Mail.ReadWrite",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "User.ReadWrite.All",
];
const PRIVILEGED_FALLBACK: &[&str] = &[
    "Global Administrator",
    "Privileged Role Administrator",
    "Privileged Authentication Administrator",
    "Exchange Administrator",
    "Security Administrator",
    "User Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
];
fn privileged(role: &str) -> bool {
    role.starts_with("Okta ") && role.to_ascii_lowercase().contains("admin")
        || catalogue().entra.iter().any(|r| r.privileged && r.name.eq_ignore_ascii_case(role))
            && PRIVILEGED_FALLBACK.iter().any(|p| p.eq_ignore_ascii_case(role))
}

pub fn assess(s: &Snapshot) -> Vec<Finding> {
    let mut f = vec![];
    let mut push = |rule, severity, title: &str, detail: String, subject: &str, technique| {
        f.push(Finding { rule, severity, title: title.into(), detail, subject: subject.into(), technique });
    };
    let admins: Vec<&User> = s
        .users
        .iter()
        .filter(|u| u.roles.iter().any(|r| r.name.eq_ignore_ascii_case("Global Administrator") && r.assignment != "eligible"))
        .collect();
    if admins.len() > 5 {
        push(
            "IAM-001",
            "high",
            "Too many standing Global Administrators",
            format!(
                "{} accounts hold Global Administrator permanently. Keep two break-glass accounts and make the rest eligible through PIM.",
                admins.len()
            ),
            &s.tenant,
            "T1078.004",
        );
    }
    if admins.len() < 2 {
        push(
            "IAM-002",
            "medium",
            "No break-glass Global Administrator pair",
            format!(
                "{} standing Global Administrator accounts. Keep two emergency accounts excluded from Conditional Access and monitored.",
                admins.len()
            ),
            &s.tenant,
            "T1078.004",
        );
    }
    for u in &s.users {
        let priv_roles: Vec<&RoleHold> = u.roles.iter().filter(|r| privileged(&r.name)).collect();
        let standing: Vec<&str> = priv_roles.iter().filter(|r| r.assignment != "eligible").map(|r| r.name.as_str()).collect();
        if u.enabled && !priv_roles.is_empty() && u.mfa_registered == Some(false) {
            push(
                "IAM-003",
                "critical",
                "Privileged account without MFA",
                format!(
                    "{} holds {} and has no MFA method registered.",
                    u.upn,
                    priv_roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")
                ),
                &u.upn,
                "T1078",
            );
        }
        if u.enabled && u.kind == "guest" && !priv_roles.is_empty() {
            push(
                "IAM-004",
                "high",
                "Guest account holds a privileged role",
                format!("{} is an external identity with {}.", u.upn, priv_roles[0].name),
                &u.upn,
                "T1098.003",
            );
        }
        if u.enabled && !u.roles.is_empty() && u.last_sign_in_days.is_some_and(|d| d > 90) {
            push(
                "IAM-005",
                "medium",
                "Dormant account still holds roles",
                format!(
                    "{} has not signed in for {} days and still holds {} role(s).",
                    u.upn,
                    u.last_sign_in_days.unwrap_or(0),
                    u.roles.len()
                ),
                &u.upn,
                "T1078",
            );
        }
        if u.enabled && u.kind == "guest" && u.last_sign_in_days.is_some_and(|d| d > 90) {
            push(
                "IAM-006",
                "low",
                "Stale guest account",
                format!("{} is an enabled guest with no sign-in for {} days.", u.upn, u.last_sign_in_days.unwrap_or(0)),
                &u.upn,
                "T1078",
            );
        }
        if !standing.is_empty()
            && standing.len() == priv_roles.len()
            && u.kind == "member"
            && standing.iter().any(|r| !r.eq_ignore_ascii_case("Global Administrator"))
        {
            push(
                "IAM-007",
                "medium",
                "Standing privileged role",
                format!("{} holds {} permanently. Make it eligible and time-bound.", u.upn, standing.join(", ")),
                &u.upn,
                "T1098",
            );
        }
    }
    let on: Vec<&CaPolicy> = s.conditional_access.iter().filter(|p| p.state == "enabled").collect();
    if !on.iter().any(|p| p.requires_mfa && p.applies_to == "all") {
        push(
            "IAM-010",
            "high",
            "No Conditional Access policy requires MFA for all users",
            "No enabled policy requires MFA for every user. Privileged and guest accounts are exposed to password-only sign-in.".into(),
            &s.tenant,
            "T1110",
        );
    }
    if !on.iter().any(|p| p.blocks_legacy_auth) {
        push(
            "IAM-011",
            "high",
            "Legacy authentication is not blocked",
            "No enabled policy blocks legacy authentication protocols, which bypass MFA.".into(),
            &s.tenant,
            "T1110.003",
        );
    }
    for p in &s.conditional_access {
        if p.state == "reportOnly" && p.requires_mfa {
            push(
                "IAM-012",
                "low",
                "MFA policy is report-only",
                format!("{} enforces nothing while in report-only mode.", p.name),
                &p.id,
                "T1110",
            );
        }
        let excluded_priv: Vec<&str> = p
            .excluded_user_ids
            .iter()
            .filter(|id| s.users.iter().any(|u| &u.id == *id && u.roles.iter().any(|r| privileged(&r.name))))
            .map(String::as_str)
            .collect();
        if p.state == "enabled" && p.requires_mfa && excluded_priv.len() > 2 {
            push(
                "IAM-013",
                "medium",
                "Privileged accounts excluded from MFA policy",
                format!(
                    "{} excludes {} privileged accounts. Limit exclusions to the two break-glass accounts.",
                    p.name,
                    excluded_priv.len()
                ),
                &p.id,
                "T1556",
            );
        }
    }
    let expected: BTreeMap<String, BTreeSet<String>> =
        s.expected.iter().map(|(k, v)| (k.to_lowercase(), v.iter().map(|r| r.to_lowercase()).collect())).collect();
    for r in &s.gdap {
        if r.status == "expired" {
            push(
                "IAM-020",
                "medium",
                "Expired GDAP relationship still listed",
                format!("{} for {} is expired. Remove it so nobody re-approves broad access by accident.", r.id, r.customer),
                &r.customer,
                "T1199",
            );
            continue;
        }
        if r.status != "active" {
            continue;
        }
        if r.roles.iter().any(|x| x.eq_ignore_ascii_case("Global Administrator")) {
            push(
                "IAM-021",
                "critical",
                "GDAP relationship grants Global Administrator",
                format!("{} gives the partner Global Administrator in {}. Use least-privileged roles per workload.", r.id, r.customer),
                &r.customer,
                "T1199",
            );
        }
        if r.expires_in_days.is_some_and(|d| d <= 30) {
            push(
                "IAM-022",
                "low",
                "GDAP relationship expires soon",
                format!(
                    "{} for {} expires in {} days. Renew it or let it lapse deliberately.",
                    r.id,
                    r.customer,
                    r.expires_in_days.unwrap_or(0)
                ),
                &r.customer,
                "T1199",
            );
        }
        if r.auto_extend && r.roles.iter().any(|x| privileged(x)) {
            push(
                "IAM-023",
                "medium",
                "Privileged GDAP relationship auto-extends",
                format!("{} for {} renews itself with privileged roles. Require a fresh customer approval.", r.id, r.customer),
                &r.customer,
                "T1199",
            );
        }
        if let Some(allowed) = expected.get(&r.customer.to_lowercase()) {
            let extra: Vec<&String> = r.roles.iter().filter(|x| !allowed.contains(&x.to_lowercase())).collect();
            if !extra.is_empty() {
                push(
                    "IAM-024",
                    "high",
                    "GDAP roles exceed the approved blueprint",
                    format!(
                        "{} for {} has {} that the published blueprint does not approve.",
                        r.id,
                        r.customer,
                        extra.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    &r.customer,
                    "T1199",
                );
            }
        } else if !s.expected.is_empty() {
            push(
                "IAM-025",
                "medium",
                "GDAP relationship has no blueprint",
                format!("{} for {} is not covered by any customer in the published blueprint.", r.id, r.customer),
                &r.customer,
                "T1199",
            );
        }
    }
    let known_azure: BTreeMap<String, BTreeSet<String>> =
        s.expected_azure.iter().map(|(k, v)| (k.to_lowercase(), v.iter().map(|r| r.to_lowercase()).collect())).collect();
    for l in &s.lighthouse {
        if let Some(allowed) = known_azure.get(&l.customer.to_lowercase()) {
            let extra: Vec<String> = l
                .role_definition_ids
                .iter()
                .filter(|r| !allowed.contains(&r.to_lowercase()))
                .map(|r| crate::catalog::find_azure(r).map_or(r.clone(), |x| x.name.clone()))
                .collect();
            if !extra.is_empty() {
                push(
                    "IAM-040",
                    "high",
                    "Lighthouse delegation exceeds the approved blueprint",
                    format!("{} for {} grants {} that the published blueprint does not approve.", l.offer, l.customer, extra.join(", ")),
                    &l.customer,
                    "T1199",
                );
            }
        } else if !s.expected_azure.is_empty() {
            push(
                "IAM-041",
                "medium",
                "Lighthouse delegation has no blueprint",
                format!("{} in subscription {} is not covered by any customer in the published blueprint.", l.offer, l.subscription),
                &l.customer,
                "T1199",
            );
        }
    }
    if !s.expected.is_empty() {
        for t in &s.cipp_tenants {
            if !expected.keys().any(|c| t.to_lowercase().contains(c.as_str()) || c.contains(&t.to_lowercase())) {
                push(
                    "IAM-026",
                    "medium",
                    "CIPP manages a tenant with no blueprint",
                    format!("{t} is managed in CIPP but is not a customer in the published blueprint."),
                    t,
                    "T1199",
                );
            }
        }
    }
    for a in &s.apps {
        if a.secret_expires_in_days.is_some_and(|d| d < 0) {
            push(
                "IAM-030",
                "medium",
                "Application secret has expired",
                format!("{} has an expired secret. Remove it or rotate it.", a.name),
                &a.id,
                "T1552",
            );
        } else if a.secret_expires_in_days.is_some_and(|d| d <= 30) {
            push(
                "IAM-031",
                "low",
                "Application secret expires soon",
                format!("{} secret expires in {} days.", a.name, a.secret_expires_in_days.unwrap_or(0)),
                &a.id,
                "T1552",
            );
        }
        let hot: Vec<&String> = a.permissions.iter().filter(|p| HIGH_APP_PERMS.iter().any(|h| h.eq_ignore_ascii_case(p))).collect();
        if !hot.is_empty() {
            push(
                "IAM-032",
                if a.owner_count == Some(0) { "high" } else { "medium" },
                "Application holds high-impact permissions",
                format!(
                    "{} has {}{}.",
                    a.name,
                    hot.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", "),
                    if a.owner_count == Some(0) { " and no owner" } else { "" }
                ),
                &a.id,
                "T1098.001",
            );
        }
    }
    f
}
pub fn score(findings: &[Finding]) -> i64 {
    let penalty: i64 = findings
        .iter()
        .map(|f| match f.severity {
            "critical" => 25,
            "high" => 12,
            "medium" => 5,
            _ => 1,
        })
        .sum();
    (100 - penalty).max(0)
}
/// SecOps generic-ingest shape. `alert: true` for medium and above so `secops-data` routes it.
pub fn events(tenant: &str, at_iso: &str, findings: &[Finding]) -> Vec<Value> {
    findings
        .iter()
        .map(|f| {
            json!({
                "id": format!("access-{}-{}-{}", tenant, f.rule, f.subject),
                "TimeGenerated": at_iso, "Severity": f.severity, "RecordType": "alert",
                "alert": matches!(f.severity, "critical" | "high" | "medium"),
                "Title": f.title, "Message": f.detail, "Account": f.subject, "Rule": f.rule, "Technique": f.technique,
                "Source": "basyrix-access"
            })
        })
        .collect()
}
