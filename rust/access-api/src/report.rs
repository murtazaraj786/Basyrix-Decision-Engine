//! Markdown access review for one scope (the whole blueprint or one customer).
use crate::model::*;
use crate::policy::{customer_findings, describe, policies};
use crate::scope::{mappings_of, resolve, shared_access_findings};
use crate::validate::{counts, validate, Issue};
use std::fmt::Write;

pub struct Review {
    pub scoped: Blueprint,
    pub findings: Vec<Issue>,
    pub shared: Vec<String>,
}
pub fn review(bp: &Blueprint, customer: Option<&Customer>) -> Review {
    let scoped = resolve(bp, customer);
    let mut findings = validate(&scoped);
    let mut shared = vec![];
    if let Some(c) = customer {
        let mut f = customer_findings(bp, c, &scoped);
        f.append(&mut findings);
        findings = f;
        shared = shared_access_findings(bp, c);
    }
    Review { scoped, findings, shared }
}
pub fn pim_text(g: &Group) -> String {
    let p = &g.pim;
    if p.policy_unrecorded {
        return "Policy unrecorded".into();
    }
    if !p.enabled {
        return "Disabled".into();
    }
    let yn = |b: bool, w: &str| format!("{w} {}", if b { "required" } else { "optional" });
    format!(
        "{} h, {}, {}, {}",
        p.activation_hours,
        yn(p.require_approval, "approval"),
        yn(p.require_mfa, "MFA"),
        yn(p.require_justification, "justification")
    )
}
pub fn markdown(bp: &Blueprint, customer: Option<&Customer>) -> String {
    let r = review(bp, customer);
    let names: std::collections::BTreeMap<&str, &str> = r.scoped.groups.iter().map(|g| (g.id.as_str(), g.name.as_str())).collect();
    let mut o = String::new();
    let _ = writeln!(o, "# Access review: {}\n", bp.metadata.name);
    match customer {
        Some(c) => {
            let pol = c.access_policy_id.as_ref().and_then(|id| policies(bp).into_iter().find(|p| &p.id == id));
            let _ = writeln!(
                o,
                "Customer: **{}**. Staff policy: {}.\n",
                c.name,
                pol.map_or("none selected".into(), |p| format!("{} ({})", p.name, describe(&p.criteria)))
            );
        }
        None => {
            let _ = writeln!(o, "Scope: full blueprint (no customer selected).\n");
        }
    }
    let c = counts(&r.findings);
    let _ = writeln!(o, "Findings: {} errors, {} warnings, {} notes.\n", c["error"], c["warning"], c["info"]);
    let _ = writeln!(o, "## Provider mappings\n\n| Persona | Provider | Role | Partner group | Access |\n| --- | --- | --- | --- | --- |");
    for p in &r.scoped.personas {
        for m in mappings_of(p) {
            let acc = match (m.access.as_deref(), &m.policy) {
                (Some("eligible"), Some(pl)) => {
                    format!("Eligible, {} h, MFA {}, approval {}", pl.maximum_activation_hours, pl.require_mfa, pl.require_approval)
                }
                (Some(a), _) => a.to_owned(),
                _ => "Delegated role".into(),
            };
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                p.name,
                m.provider,
                m.role,
                names.get(m.group_id.as_str()).unwrap_or(&m.group_id.as_str()),
                acc
            );
        }
    }
    let _ = writeln!(o, "\n## Group membership and PIM\n\n| Group | Type | PIM | Nested groups |\n| --- | --- | --- | --- |");
    for g in &r.scoped.groups {
        let nested: Vec<&str> = g.nested_group_ids.iter().map(|n| names.get(n.as_str()).copied().unwrap_or(n)).collect();
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} |",
            g.name,
            g.group_type,
            pim_text(g),
            if nested.is_empty() { "-".into() } else { nested.join(", ") }
        );
    }
    if !r.findings.is_empty() {
        let _ = writeln!(o, "\n## Findings\n");
        for f in &r.findings {
            let _ = writeln!(o, "- **{}** [{}] {}: {}", f.severity, f.provider, f.title, f.detail);
        }
    }
    if !r.shared.is_empty() {
        let _ = writeln!(o, "\n## Shared access to verify\n");
        for s in &r.shared {
            let _ = writeln!(o, "- {s}");
        }
    }
    o
}
