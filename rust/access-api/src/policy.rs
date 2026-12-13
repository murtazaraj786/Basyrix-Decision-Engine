//! Customer access policies: who may be given a customer's access, judged from the staff
//! eligibility each group declares. Staff may be based in ANY listed country and must hold ALL
//! listed assurances.
use crate::model::*;
use crate::scope::{mappings_of, resolve};
use crate::validate::Issue;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const UK_SC: &str = "assurance-sc-clearance";
pub fn assurances(bp: &Blueprint) -> Vec<Assurance> {
    let mut v: Vec<Assurance> = [
        (UK_SC, "UK Security Check (SC)"),
        ("assurance-uk-dv", "UK Developed Vetting (DV)"),
        ("assurance-us-confidential", "US Confidential clearance"),
        ("assurance-us-secret", "US Secret clearance"),
        ("assurance-us-top-secret", "US Top Secret clearance"),
    ]
    .iter()
    .map(|(id, name)| Assurance { id: (*id).into(), name: (*name).into() })
    .collect();
    v.extend(bp.staff_assurances.iter().cloned());
    v
}
fn pol(id: &str, name: &str, c: &[&str], a: &[&str]) -> Policy {
    Policy {
        id: id.into(),
        name: name.into(),
        criteria: PolicyCriteria {
            country_codes: c.iter().map(|s| (*s).into()).collect(),
            assurance_ids: a.iter().map(|s| (*s).into()).collect(),
            country_requirements: vec![],
        },
    }
}
pub fn policies(bp: &Blueprint) -> Vec<Policy> {
    bp.access_policies.clone().unwrap_or_else(|| {
        vec![
            pol("policy-approved-staff", "Any approved staff", &[], &[]),
            pol("policy-uk-staff", "UK-based staff", &["GB"], &[]),
            pol("policy-uk-sc-staff", "UK-based staff with SC clearance", &["GB"], &[UK_SC]),
            pol("policy-us-secret-staff", "US-based staff with Secret clearance", &["US"], &["assurance-us-secret"]),
            pol("policy-us-top-secret-staff", "US-based staff with Top Secret clearance", &["US"], &["assurance-us-top-secret"]),
        ]
    })
}
/// Declared staff eligibility of a group; `None` = unrecorded, `Some(None)` = nested only.
pub fn eligibility(g: &Group) -> Option<Option<StaffCriteria>> {
    match &g.staff_eligibility {
        Some(Eligibility::Nested(_)) => return Some(None),
        Some(Eligibility::Criteria(c)) => return Some(Some(c.clone())),
        None => {}
    }
    match g.staff_audience.as_deref() {
        None => None,
        Some("nested-only") => Some(None),
        Some(a) => Some(Some(StaffCriteria {
            country_codes: if a == "uk-based" || a == "uk-based-sc" { vec!["GB".into()] } else { vec![] },
            assurance_ids: if a == "sc-cleared" || a == "uk-based-sc" { vec![UK_SC.into()] } else { vec![] },
        })),
    }
}
pub fn criteria_problems(codes: &[String], ids: &[String], known: &[Assurance]) -> Vec<String> {
    let mut out = vec![];
    for c in codes.iter().collect::<BTreeSet<_>>() {
        if !(c.len() == 2 && c.chars().all(|x| x.is_ascii_uppercase())) {
            out.push(format!("Invalid staff country code {}.", if c.is_empty() { "(blank)" } else { c }));
        }
    }
    for id in ids.iter().collect::<BTreeSet<_>>() {
        let n = known.iter().filter(|a| &a.id == id).count();
        if n != 1 || known.iter().any(|a| &a.id == id && a.name.trim().is_empty()) {
            out.push(format!("Unavailable staff assurance {}.", if id.is_empty() { "(blank)" } else { id }));
        }
    }
    out
}
pub fn policy_problems(c: &PolicyCriteria, known: &[Assurance]) -> Vec<String> {
    let mut ids = c.assurance_ids.clone();
    ids.extend(c.country_requirements.iter().flat_map(|r| r.assurance_ids.clone()));
    let mut p = criteria_problems(&c.country_codes, &ids, known);
    let mut seen = BTreeSet::new();
    for r in &c.country_requirements {
        if !c.country_codes.contains(&r.country_code) {
            p.push(format!("Add {} to the allowed staff countries or remove its requirements.", r.country_code));
        }
        if !seen.insert(r.country_code.clone()) {
            p.push(format!("Use one set of country-specific requirements for {}.", r.country_code));
        }
    }
    p
}
/// Whether a staff member with these attributes satisfies a policy.
pub fn staff_meets(country: &str, held: &[String], c: &PolicyCriteria) -> bool {
    (c.country_codes.is_empty() || c.country_codes.iter().any(|x| x == country))
        && c.assurance_ids.iter().all(|a| held.contains(a))
        && c.country_requirements.iter().filter(|r| r.country_code == country).all(|r| r.assurance_ids.iter().all(|a| held.contains(a)))
}
fn audience_meets(a: &Option<StaffCriteria>, c: &PolicyCriteria) -> bool {
    let Some(a) = a else { return false };
    let loc = c.country_codes.is_empty() || (!a.country_codes.is_empty() && a.country_codes.iter().all(|x| c.country_codes.contains(x)));
    loc && c.assurance_ids.iter().all(|i| a.assurance_ids.contains(i))
        && c.country_requirements
            .iter()
            .all(|r| !a.country_codes.contains(&r.country_code) || r.assurance_ids.iter().all(|i| a.assurance_ids.contains(i)))
}
pub fn describe(c: &PolicyCriteria) -> String {
    let loc =
        if c.country_codes.is_empty() { "Any approved staff".to_owned() } else { format!("Staff based in {}", c.country_codes.join(", ")) };
    if c.assurance_ids.is_empty() {
        loc
    } else {
        format!("{loc} with {}", c.assurance_ids.join(" + "))
    }
}
/// Every group that can carry a customer's access (directly or nested) must declare staff that meet the policy.
pub fn customer_findings(bp: &Blueprint, c: &Customer, scoped: &Blueprint) -> Vec<Issue> {
    let path = format!("customerProfiles.{}.accessPolicyId", c.id);
    let Some(pid) = &c.access_policy_id else { return vec![] };
    let all = policies(bp);
    let matching: Vec<&Policy> = all.iter().filter(|p| &p.id == pid).collect();
    if matching.len() != 1 || matching[0].name.trim().is_empty() {
        return vec![Issue::new(
            "error",
            "Customer policy",
            "Customer access policy is unavailable",
            "Select a named policy before preparing the customer's access template.",
            Some(path),
        )];
    }
    let req = &matching[0].criteria;
    let problems = policy_problems(req, &assurances(bp));
    if !problems.is_empty() {
        return vec![Issue::new(
            "error",
            "Customer policy",
            "Customer access policy has unavailable requirements",
            &problems.join(" "),
            Some(path),
        )];
    }
    if req.country_codes.is_empty() && req.assurance_ids.is_empty() {
        return vec![];
    }
    let groups: BTreeMap<&str, &Group> = scoped.groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in scoped.personas.iter().flat_map(mappings_of) {
        roles.entry(m.group_id.clone()).or_default().insert(format!("{} {}", m.provider, m.role));
    }
    let mut out = vec![];
    for (root, rs) in &roles {
        let mut q = VecDeque::from([(root.clone(), vec![])]);
        let mut seen = BTreeSet::from([root.clone()]);
        while let Some((id, trail)) = q.pop_front() {
            let Some(g) = groups.get(id.as_str()) else { continue };
            let mut trail = trail;
            trail.push(if g.name.is_empty() { id.clone() } else { g.name.clone() });
            for n in &g.nested_group_ids {
                if seen.insert(n.clone()) {
                    q.push_back((n.clone(), trail.clone()));
                }
            }
            match eligibility(g) {
                Some(None) => continue,
                Some(a) if audience_meets(&a, req) => continue,
                other => {
                    let declared =
                        if other.is_some() { "Declared audience is narrower than the policy" } else { "Staff eligibility unrecorded" };
                    out.push(Issue::new(
                        "error",
                        "Customer policy",
                        if other.is_some() { "Group audience does not meet the customer policy" } else { "Group audience is unrecorded" },
                        &format!(
                            "{} via {}. {declared}. Policy requires {}.",
                            rs.iter().cloned().collect::<Vec<_>>().join(", "),
                            trail.join(" -> "),
                            describe(req)
                        ),
                        Some(format!("groups.{id}.staffEligibility")),
                    ));
                }
            }
        }
    }
    out
}
pub fn scoped_for<'a>(bp: &Blueprint, c: &'a Customer) -> (Blueprint, &'a Customer) {
    (resolve(bp, Some(c)), c)
}
