//! Blueprint validation: the open format's rules, plus Basyrix identity-security rules
//! (privileged roles without PIM controls, separation-of-duties conflicts, orphan groups).
use crate::catalog::{find_azure, find_gdap, LA_CONTRIBUTOR, LA_READER, UAA};
use crate::model::*;
use crate::policy::{assurances, criteria_problems, eligibility, policies, policy_problems};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Issue {
    pub id: String,
    pub severity: String,
    pub provider: String,
    pub title: String,
    pub detail: String,
    pub path: Option<String>,
}
impl Issue {
    pub fn new(sev: &str, provider: &str, title: &str, detail: &str, path: Option<String>) -> Self {
        Issue {
            id: format!("{provider}:{title}:{}", path.clone().unwrap_or_default()),
            severity: sev.into(),
            provider: provider.into(),
            title: title.into(),
            detail: detail.into(),
            path,
        }
    }
}
fn is_guid(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, x)| x.len() == *n && x.chars().all(|c| c.is_ascii_hexdigit()))
}

type Adder<'a> = &'a mut dyn FnMut(&str, &str, &str, String, Option<String>);

pub struct Plan {
    pub error: Option<String>,
    pub separate: Option<String>,
    pub authorization: Option<Lighthouse>,
}
/// What Azure Lighthouse can actually be asked to grant for one assignment.
pub fn plan_lighthouse(a: &Lighthouse) -> Plan {
    let none = |e: Option<String>, s: Option<String>| Plan { error: e, separate: s, authorization: None };
    let Some(role) = find_azure(&a.role_definition_id) else {
        return none(Some(format!("{} is outside the role catalogue.", a.role_name)), None);
    };
    let delegated = a.delegated_role_definition_ids.clone().unwrap_or_default();
    let mut ok = a.clone();
    ok.role_definition_id = role.role_definition_id.clone();
    if role.role_definition_id == UAA {
        if a.access != "permanent" || delegated.is_empty() {
            return none(
                Some(
                    "User Access Administrator requires a permanent authorization with an explicit managed identity role allow-list."
                        .into(),
                ),
                None,
            );
        }
        let ids: BTreeSet<String> = delegated.iter().map(|d| d.trim().to_lowercase()).collect();
        let bad: Vec<String> = ids
            .iter()
            .filter(|i| !find_azure(i).is_some_and(|r| r.supported()) && *i != LA_CONTRIBUTOR && *i != LA_READER)
            .map(|i| find_azure(i).map_or(i.clone(), |r| r.name.clone()))
            .collect();
        if !bad.is_empty() {
            return none(Some(format!("Review unsupported managed identity role definitions: {}.", bad.join(", "))), None);
        }
        let verified: Vec<String> = ids.iter().filter(|i| *i != LA_READER).cloned().collect();
        if verified.is_empty() {
            return none(
                Some("At least one reviewed managed identity role is required before this authorization can be exported.".into()),
                None,
            );
        }
        let sep = (verified.len() < ids.len()).then(|| {
            "Log Analytics Reader is recorded for managed identities. Verify support separately before adding it to the allow-list."
                .to_owned()
        });
        ok.delegated_role_definition_ids = Some(verified);
        return Plan { error: None, separate: sep, authorization: Some(ok) };
    }
    if !delegated.is_empty() {
        return none(Some("Only User Access Administrator can record delegated role definitions.".into()), None);
    }
    if role.role_definition_id == LA_READER || role.role_definition_id == LA_CONTRIBUTOR {
        return none(
            None,
            Some(format!(
                "{} requires a separate customer-approved access path. Azure Lighthouse excludes direct roles with DataActions.",
                role.name
            )),
        );
    }
    if !role.supported() {
        return none(Some(role.reason.clone().unwrap_or_else(|| format!("{} is not supported.", role.name))), None);
    }
    Plan { error: None, separate: None, authorization: Some(ok) }
}

/// Role pairs one group should never hold together: the same person could then both make and
/// approve a change, or both administer identity and erase the evidence.
const TOXIC: &[(&str, &str)] = &[
    ("Global Administrator", "Security Administrator"),
    ("Privileged Role Administrator", "Privileged Authentication Administrator"),
    ("Exchange Administrator", "Compliance Administrator"),
    ("User Administrator", "Authentication Administrator"),
    ("Security Administrator", "Security Reader"),
];

pub fn validate(bp: &Blueprint) -> Vec<Issue> {
    let mut v: Vec<Issue> = vec![];
    let mut add = |sev: &str, prov: &str, t: &str, d: String, p: Option<String>| v.push(Issue::new(sev, prov, t, &d, p));
    if bp.api_version != API_VERSION || bp.kind != KIND {
        add("error", "Blueprint", "Unsupported document shape", format!("Use {API_VERSION} and kind {KIND}."), None);
    }
    if bp.metadata.name.trim().is_empty() {
        add(
            "error",
            "Blueprint",
            "Blueprint name is required",
            "Give the model a stable, Git-friendly name.".into(),
            Some("metadata.name".into()),
        );
    }
    if bp.settings.offer_name.trim().is_empty() {
        add(
            "error",
            "Lighthouse",
            "Offer name is required",
            "The Lighthouse registration definition needs a reviewable offer name.".into(),
            Some("settings.offerName".into()),
        );
    }
    if !bp.settings.managing_tenant_id.is_empty() && !is_guid(&bp.settings.managing_tenant_id) {
        add(
            "error",
            "Lighthouse",
            "Managing tenant ID is not a GUID",
            "Leave it blank for a parameterised export or enter a valid tenant GUID.".into(),
            Some("settings.managingTenantId".into()),
        );
    }
    let groups: BTreeMap<&str, &Group> = bp.groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let ids_unique = |kind: &str, ids: Vec<&str>, add: Adder| {
        let mut seen = BTreeSet::new();
        for id in ids {
            if id.trim().is_empty() || !seen.insert(id) {
                add(
                    "error",
                    "Blueprint",
                    &format!("Invalid {kind} ID"),
                    format!("Each {kind} needs a unique, non-empty ID. Check {}.", if id.is_empty() { "(blank)" } else { id }),
                    None,
                );
            }
        }
    };
    ids_unique("group", bp.groups.iter().map(|g| g.id.as_str()).collect(), &mut add);
    ids_unique("persona", bp.personas.iter().map(|p| p.id.as_str()).collect(), &mut add);
    ids_unique("customer profile", bp.customer_profiles.iter().map(|c| c.id.as_str()).collect(), &mut add);
    let known = assurances(bp);
    let pols = policies(bp);
    for p in &pols {
        let pr = policy_problems(&p.criteria, &known);
        if !pr.is_empty() {
            add(
                "error",
                "Customer policy",
                "Invalid access policy requirements",
                format!("{}. {}", p.name, pr.join(" ")),
                Some(format!("accessPolicies.{}.criteria", p.id)),
            );
        }
    }
    for c in &bp.customer_profiles {
        if c.name.trim().is_empty() {
            add(
                "error",
                "Blueprint",
                "Customer profile name is required",
                "Enter a name for the customer profile.".into(),
                Some(format!("customerProfiles.{}.name", c.id)),
            );
        }
        if c.access_policy_id.as_ref().is_some_and(|id| !pols.iter().any(|p| &p.id == id)) {
            add(
                "error",
                "Customer policy",
                "Customer access policy is missing",
                format!("{} references an unavailable policy.", c.name),
                Some(format!("customerProfiles.{}.accessPolicyId", c.id)),
            );
        }
    }
    let mut names: BTreeMap<String, &str> = BTreeMap::new();
    for g in &bp.groups {
        let path = format!("groups.{}", g.id);
        if let Some(Some(c)) = eligibility(g) {
            let pr = criteria_problems(&c.country_codes, &c.assurance_ids, &known);
            if !pr.is_empty() {
                add(
                    "error",
                    "Customer policy",
                    "Invalid group eligibility",
                    format!("{}. {}", g.name, pr.join(" ")),
                    Some(format!("{path}.staffEligibility")),
                );
            }
        }
        if g.name.trim().is_empty() {
            add(
                "error",
                "Entra",
                "Group name is required",
                "Every group needs a reviewable display name.".into(),
                Some(format!("{path}.name")),
            );
        }
        if let Some(prev) = names.insert(g.name.trim().to_lowercase(), &g.id) {
            add(
                "error",
                "Entra",
                "Duplicate group name",
                format!("{} is also used by group {prev}.", g.name),
                Some(format!("{path}.name")),
            );
        }
        if g.role_assignable && g.group_type != "security" {
            add(
                "error",
                "Entra",
                "Role-assignable group must be a security group",
                format!("{} is modelled as {}.", g.name, g.group_type),
                Some(path.clone()),
            );
        }
        if g.role_assignable && g.membership_type == "dynamic" {
            add(
                "error",
                "Entra",
                "Role-assignable groups cannot be dynamic",
                format!("{} must use assigned membership.", g.name),
                Some(path.clone()),
            );
        }
        if g.role_assignable && !g.nested_group_ids.is_empty() {
            add(
                "error",
                "Entra",
                "Nested active groups are not supported",
                format!("{} is role-assignable and cannot contain other groups as active members.", g.name),
                Some(format!("{path}.nestedGroupIds")),
            );
        }
        if g.pim.enabled && g.membership_type == "dynamic" {
            add(
                "error",
                "PIM",
                "Dynamic groups cannot be managed by PIM for Groups",
                format!("{} must use assigned membership or have group PIM disabled.", g.name),
                Some(path.clone()),
            );
        }
        if g.pim.enabled {
            for (f, d) in [
                ("eligibilityDays", g.pim.eligibility_days),
                ("approvalTimeoutDays", g.pim.approval_timeout_days),
                ("activeAssignmentDays", g.pim.active_assignment_days),
            ] {
                if d.is_some_and(|d| d < 1) {
                    add(
                        "error",
                        "PIM",
                        "Invalid PIM duration",
                        "Enter a positive number of whole days.".into(),
                        Some(format!("{path}.pim.{f}")),
                    );
                }
            }
            match &g.pim.approver_group_id {
                None if g.pim.require_approval => add(
                    "warning",
                    "PIM",
                    "PIM approval setup incomplete",
                    format!("Select a separate approver group for {} and verify its approvers in Entra.", g.name),
                    Some(format!("{path}.pim.approverGroupId")),
                ),
                Some(a) if !groups.contains_key(a.as_str()) || *a == g.id => add(
                    "error",
                    "PIM",
                    "Invalid PIM approver group",
                    "Select a separate existing group for approvers.".into(),
                    Some(format!("{path}.pim.approverGroupId")),
                ),
                _ => {}
            }
        }
        if g.pim.policy_unrecorded {
            add(
                "warning",
                "PIM",
                "PIM policy unrecorded",
                format!("Confirm the activation controls for {} before granting membership.", g.name),
                Some(format!("{path}.pim")),
            );
        }
        for n in &g.nested_group_ids {
            if !groups.contains_key(n.as_str()) {
                add(
                    "error",
                    "Entra",
                    "Nested group does not exist",
                    format!("{} references missing group {n}.", g.name),
                    Some(format!("{path}.nestedGroupIds")),
                );
            }
            if *n == g.id {
                add(
                    "error",
                    "Entra",
                    "Group cannot contain itself",
                    format!("{} has a self-referencing membership.", g.name),
                    Some(format!("{path}.nestedGroupIds")),
                );
            }
        }
    }
    // Cycles (iterative colour DFS).
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for g in &bp.groups {
        let mut stack = vec![(g.id.as_str(), 0usize)];
        while let Some((id, i)) = stack.pop() {
            if i == 0 {
                match state.get(id) {
                    Some(2) => continue,
                    Some(1) => {}
                    _ => {
                        state.insert(id, 1);
                    }
                }
            }
            let kids = groups.get(id).map_or(&[][..], |g| &g.nested_group_ids[..]);
            if let Some(n) = kids.get(i) {
                stack.push((id, i + 1));
                match state.get(n.as_str()) {
                    Some(1) if n != id => add(
                        "error",
                        "Entra",
                        "Cyclic group nesting is not valid",
                        format!("{id} creates a membership cycle through {n}."),
                        Some(format!("groups.{id}.nestedGroupIds")),
                    ),
                    None if groups.contains_key(n.as_str()) => stack.push((n.as_str(), 0)),
                    _ => {}
                }
            } else {
                state.insert(id, 2);
            }
        }
    }
    let ra = bp.groups.iter().filter(|g| g.role_assignable).count();
    if ra > 500 {
        add(
            "error",
            "Entra",
            "Role-assignable group tenant limit exceeded",
            format!("{ra} groups are marked role-assignable; Microsoft documents a 500-group tenant limit."),
            None,
        );
    } else if ra >= 450 {
        add(
            "warning",
            "Entra",
            "Approaching role-assignable group tenant limit",
            format!("{ra} of the documented 500 role-assignable groups are modelled."),
            None,
        );
    }

    let mut pnames = BTreeSet::new();
    let mut gdap_groups = BTreeSet::new();
    let mut group_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut used_groups: BTreeSet<&str> = BTreeSet::new();
    let all_lh: Vec<&Lighthouse> = bp.personas.iter().flat_map(|p| p.lighthouse.iter()).collect();
    let mut eligible_sig: BTreeMap<String, String> = BTreeMap::new();
    for p in &bp.personas {
        let pp = format!("personas.{}", p.id);
        if p.name.trim().is_empty() {
            add(
                "error",
                "Blueprint",
                "Persona name is required",
                "Every persona needs a human-readable name.".into(),
                Some(format!("{pp}.name")),
            );
        } else if !pnames.insert(p.name.trim().to_lowercase()) {
            add(
                "error",
                "Blueprint",
                "Duplicate persona name",
                format!("{} is defined more than once.", p.name),
                Some(format!("{pp}.name")),
            );
        }
        for gid in &p.group_ids {
            used_groups.insert(gid);
            if !groups.contains_key(gid.as_str()) {
                add(
                    "error",
                    "Blueprint",
                    "Persona references a missing group",
                    format!("{} references {gid}.", p.name),
                    Some(format!("{pp}.groupIds")),
                );
            }
        }
        if let Some(c) = &p.cipp {
            used_groups.insert(&c.group_id);
            if !groups.contains_key(c.group_id.as_str()) {
                add(
                    "error",
                    "CIPP",
                    "CIPP mapping references a missing group",
                    format!("{} references {}.", p.name, c.group_id),
                    Some(format!("{pp}.cipp")),
                );
            }
            if c.custom_role.trim().is_empty() {
                add(
                    "warning",
                    "CIPP",
                    "CIPP custom role is blank",
                    "Basyrix records role intent but cannot verify a role against a live CIPP instance.".into(),
                    Some(format!("{pp}.cipp.customRole")),
                );
            }
        }
        let mut pairs = BTreeSet::new();
        for m in &p.gdap {
            used_groups.insert(&m.group_id);
            let role = find_gdap(&m.role, m.role_template_id.as_deref());
            match groups.get(m.group_id.as_str()) {
                None => add(
                    "error",
                    "GDAP",
                    "GDAP mapping references a missing group",
                    format!("{} references {}.", p.name, m.group_id),
                    Some(format!("{pp}.gdap")),
                ),
                Some(g) => {
                    if !g.nested_group_ids.is_empty() && !gdap_groups.contains(&g.id) {
                        add("warning", "GDAP", "Verify nested GDAP access", format!("{} holds GDAP roles and has nested groups. Check that customer workloads recognise nested membership, including after PIM activation and expiry.", g.name), Some(format!("groups.{}.nestedGroupIds", g.id)));
                    }
                    gdap_groups.insert(g.id.clone());
                    if g.group_type != "security" {
                        add(
                            "error",
                            "GDAP",
                            "GDAP requires a security group",
                            format!("{} is modelled as {}.", g.name, g.group_type),
                            Some(format!("{pp}.gdap")),
                        );
                    }
                    if let Some(r) = role {
                        group_roles.entry(g.id.clone()).or_default().insert(r.name.clone());
                        if r.privileged && !g.pim.enabled {
                            add("warning", "PIM", "Privileged GDAP role without PIM", format!("{} grants {} through {} with standing membership. Manage the group with PIM for Groups, MFA and approval.", p.name, r.name, g.name), Some(format!("groups.{}.pim", g.id)));
                        }
                        if r.privileged && g.pim.enabled && !g.pim.require_mfa {
                            add(
                                "error",
                                "PIM",
                                "Privileged role activation without MFA",
                                format!("{} holds {} and does not require MFA on activation.", g.name, r.name),
                                Some(format!("groups.{}.pim.requireMfa", g.id)),
                            );
                        }
                    }
                }
            }
            if m.role.trim().is_empty() {
                add(
                    "error",
                    "GDAP",
                    "GDAP role is required",
                    format!("{} has an empty delegated role mapping.", p.name),
                    Some(format!("{pp}.gdap")),
                );
            }
            if role.is_some_and(|r| !r.name.eq_ignore_ascii_case(m.role.trim())) {
                add(
                    "warning",
                    "GDAP",
                    "Role name differs from template ID",
                    format!("The selected template identifies {}. The review uses that role.", role.map_or("", |r| &r.name)),
                    Some(format!("{pp}.gdap")),
                );
            }
            if role.is_none_or(|r| !r.gdap_documented) {
                add("warning", "GDAP", "Verify GDAP role availability", format!("{} is not confirmed by the bundled Partner Center references. Check the relationship and workload before approval.", if m.role.is_empty() { "This role" } else { &m.role }), Some(format!("{pp}.gdap")));
            }
            if role.is_some_and(|r| r.privileged) {
                add(
                    "warning",
                    "GDAP",
                    "Privileged Entra role",
                    format!(
                        "{} grants privileged permissions. Review the customer-approved scope and least-privileged alternatives.",
                        role.map_or("", |r| &r.name)
                    ),
                    Some(format!("{pp}.gdap")),
                );
            }
            let key = format!("{}:{}", m.group_id, role.map_or(m.role.trim().to_lowercase(), |r| r.template_id.clone()));
            if !pairs.insert(key) {
                add(
                    "warning",
                    "GDAP",
                    "Duplicate GDAP mapping",
                    format!("{} is mapped to the same group more than once for {}.", m.role, p.name),
                    Some(format!("{pp}.gdap")),
                );
            }
        }
        for a in &p.lighthouse {
            used_groups.insert(&a.group_id);
            let g = groups.get(a.group_id.as_str());
            match g {
                None => add(
                    "error",
                    "Lighthouse",
                    "Lighthouse assignment references a missing group",
                    format!("{} references {}.", p.name, a.group_id),
                    Some(format!("{pp}.lighthouse")),
                ),
                Some(g) if g.group_type != "security" => add(
                    "error",
                    "Lighthouse",
                    "Lighthouse group must be a security group",
                    format!("{} is modelled as {}.", g.name, g.group_type),
                    Some(format!("{pp}.lighthouse")),
                ),
                _ => {}
            }
            let gname = g.map_or(a.group_id.as_str(), |g| g.name.as_str());
            let plan = plan_lighthouse(a);
            if let Some(e) = &plan.error {
                add(
                    "error",
                    "Lighthouse",
                    if find_azure(&a.role_definition_id).is_some() {
                        "Unsupported Lighthouse role"
                    } else {
                        "Role is outside the role catalogue"
                    },
                    e.clone(),
                    Some(format!("{pp}.lighthouse")),
                );
            }
            if let Some(s) = &plan.separate {
                add("warning", "Lighthouse", "Separate access setup required", format!("{gname}. {s}"), Some(format!("{pp}.lighthouse")));
            }
            if find_azure(&a.role_definition_id).is_some_and(|r| r.category == "Privileged")
                && g.is_some_and(|g| !g.pim.enabled)
                && a.access == "permanent"
            {
                add(
                    "warning",
                    "PIM",
                    "Privileged Azure role held permanently",
                    format!("{} holds {} permanently with no PIM on {gname}.", p.name, a.role_name),
                    Some(format!("{pp}.lighthouse")),
                );
            }
            if a.access == "eligible" {
                if bp.settings.cloud != "public" {
                    add(
                        "error",
                        "Lighthouse",
                        "Eligible authorizations require the public cloud",
                        "Microsoft does not currently support Lighthouse eligible authorizations in national clouds.".into(),
                        Some(format!("{pp}.lighthouse")),
                    );
                }
                match &a.access_policy {
                    None => add(
                        "error",
                        "Lighthouse",
                        "Eligible assignment needs an access policy",
                        format!("{} has no activation policy.", a.role_name),
                        Some(format!("{pp}.lighthouse")),
                    ),
                    Some(ap) => {
                        if !(0.5..=8.0).contains(&ap.maximum_activation_hours) {
                            add(
                                "error",
                                "Lighthouse",
                                "Activation duration is outside the supported range",
                                "Use 0.5 to 8 hours for eligible authorizations.".into(),
                                Some(format!("{pp}.lighthouse")),
                            );
                        }
                        let sig = format!("{}|{}|{}", ap.maximum_activation_hours, ap.require_mfa, ap.require_approval);
                        if eligible_sig.get(&a.role_definition_id).is_some_and(|s| *s != sig) {
                            add(
                                "error",
                                "Lighthouse",
                                "Eligible policies differ for the same role",
                                format!("All eligible {} authorizations must use identical access policy settings.", a.role_name),
                                Some(format!("{pp}.lighthouse")),
                            );
                        } else {
                            eligible_sig.insert(a.role_definition_id.clone(), sig);
                        }
                    }
                }
                let standing = all_lh.iter().any(|c| {
                    c.group_id == a.group_id
                        && c.access == "permanent"
                        && c.role_definition_id != a.role_definition_id
                        && find_azure(&c.role_definition_id).is_some_and(|r| r.supported() && r.grants_portal_read)
                });
                if !standing {
                    add(
                        "warning",
                        "Lighthouse",
                        "Eligible assignment needs standing read access",
                        format!("Add a permanent Reader-equivalent role for {gname} so users can elevate in the Azure portal."),
                        Some(format!("{pp}.lighthouse")),
                    );
                }
            }
        }
    }
    for (gid, roles) in &group_roles {
        for (a, b) in TOXIC {
            if roles.contains(*a) && roles.contains(*b) {
                let name = groups.get(gid.as_str()).map_or(gid.as_str(), |g| g.name.as_str());
                add(
                    "warning",
                    "SoD",
                    "Conflicting GDAP roles on one group",
                    format!("{name} holds both {a} and {b}. Split them across groups so one person cannot hold both."),
                    Some(format!("groups.{gid}")),
                );
            }
        }
    }
    for g in &bp.groups {
        let referenced = used_groups.contains(g.id.as_str())
            || bp.groups.iter().any(|o| o.nested_group_ids.contains(&g.id) || o.pim.approver_group_id.as_deref() == Some(&g.id));
        if !referenced {
            add(
                "info",
                "Blueprint",
                "Group is not used",
                format!("{} is not referenced by any persona, mapping, nesting or PIM approver.", g.name),
                Some(format!("groups.{}", g.id)),
            );
        }
    }
    if !bp.customer_profiles.is_empty() && gdap_groups.len() >= 80 {
        add(
            "info",
            "GDAP",
            "Combined blueprint GDAP groups",
            format!(
                "{} unique groups are mapped across the base blueprint. Select a customer to check the 100-group limit for that scope.",
                gdap_groups.len()
            ),
            None,
        );
    } else if gdap_groups.len() > 100 {
        add(
            "error",
            "GDAP",
            "Customer security-group limit exceeded",
            format!("{} unique groups are mapped; Partner Center documents a maximum of 100 per customer.", gdap_groups.len()),
            None,
        );
    } else if gdap_groups.len() >= 80 {
        add(
            "warning",
            "GDAP",
            "Approaching customer security-group limit",
            format!("{} of the documented 100 groups per customer are mapped.", gdap_groups.len()),
            None,
        );
    }
    if bp.personas.is_empty() {
        add("warning", "Blueprint", "No personas yet", "Add a persona to start modelling access.".into(), None);
    }
    if bp.settings.managing_tenant_id.is_empty() {
        add(
            "info",
            "Lighthouse",
            "Tenant ID remains parameterised",
            "The exported template will request the managing tenant ID at deployment time.".into(),
            None,
        );
    }
    if bp.personas.iter().any(|p| p.cipp.is_some()) {
        add(
            "info",
            "CIPP",
            "Planning output only",
            "CIPP custom-role names are documented intent; Basyrix does not query, verify or write to a CIPP instance.".into(),
            None,
        );
    }
    let rank = |s: &str| match s {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    };
    v.sort_by_key(|i| rank(&i.severity));
    v
}
pub fn counts(issues: &[Issue]) -> serde_json::Value {
    let n = |s: &str| issues.iter().filter(|i| i.severity == s).count();
    serde_json::json!({"error": n("error"), "warning": n("warning"), "info": n("info")})
}
