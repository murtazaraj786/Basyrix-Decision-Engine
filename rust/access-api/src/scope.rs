//! Flattening personas into mappings and scoping a blueprint to one customer.
use crate::catalog::{find_azure, find_gdap};
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub fn mappings_of(p: &Persona) -> Vec<Mapping> {
    let mut v = vec![];
    if let Some(c) = &p.cipp {
        v.push(Mapping {
            persona_id: p.id.clone(),
            provider: "CIPP".into(),
            id: "cipp".into(),
            group_id: c.group_id.clone(),
            role: c.custom_role.clone(),
            role_definition_id: None,
            access: None,
            policy: None,
            delegated: vec![],
        });
    }
    for g in &p.gdap {
        let r = find_gdap(&g.role, g.role_template_id.as_deref());
        v.push(Mapping {
            persona_id: p.id.clone(),
            provider: "GDAP".into(),
            id: g.id.clone(),
            group_id: g.group_id.clone(),
            role: r.map_or(g.role.clone(), |r| r.name.clone()),
            role_definition_id: r.map(|r| r.template_id.clone()).or(g.role_template_id.clone()),
            access: None,
            policy: None,
            delegated: vec![],
        });
    }
    for l in &p.lighthouse {
        let r = find_azure(&l.role_definition_id);
        v.push(Mapping {
            persona_id: p.id.clone(),
            provider: "Lighthouse".into(),
            id: l.id.clone(),
            group_id: l.group_id.clone(),
            role: r.map_or(l.role_name.clone(), |r| r.name.clone()),
            role_definition_id: r.map(|r| r.role_definition_id.clone()).or(Some(l.role_definition_id.clone())),
            access: Some(l.access.clone()),
            policy: l.access_policy.clone(),
            delegated: l.delegated_role_definition_ids.clone().unwrap_or_default(),
        });
    }
    v
}
pub fn includes_persona(c: &Customer, id: &str) -> bool {
    c.access_selection.as_ref().is_none_or(|s| s.persona_ids.iter().any(|x| x == id)) && !c.excluded_persona_ids.iter().any(|x| x == id)
}
pub fn selection_of(personas: &[Persona]) -> Selection {
    Selection {
        persona_ids: personas.iter().map(|p| p.id.clone()).collect(),
        mappings: personas
            .iter()
            .flat_map(mappings_of)
            .map(|m| SelectedMapping {
                persona_id: m.persona_id.clone(),
                provider: m.provider.clone(),
                id: m.id.clone(),
                assignment_key: m.assignment_key(),
            })
            .collect(),
    }
}
/// The blueprint a customer actually receives. New or changed mappings are NOT inherited by an
/// explicit selection (the assignment key must still match what was approved).
pub fn resolve(bp: &Blueprint, c: Option<&Customer>) -> Blueprint {
    let Some(c) = c else { return bp.clone() };
    let excluded: BTreeSet<String> =
        c.excluded_mappings.iter().map(|m| serde_json::json!([m.persona_id, m.provider, m.id]).to_string()).collect();
    let included: Option<BTreeMap<String, String>> = c.access_selection.as_ref().map(|s| {
        s.mappings.iter().map(|m| (serde_json::json!([m.persona_id, m.provider, m.id]).to_string(), m.assignment_key.clone())).collect()
    });
    let personas: Vec<Persona> = bp
        .personas
        .iter()
        .filter(|p| includes_persona(c, &p.id))
        .map(|p| {
            let current: BTreeMap<String, String> = mappings_of(p).iter().map(|m| (m.key(), m.assignment_key())).collect();
            let allowed = |provider: &str, id: &str| {
                let key = serde_json::json!([p.id, provider, id]).to_string();
                included.as_ref().is_none_or(|i| i.get(&key).is_some() && i.get(&key) == current.get(&key)) && !excluded.contains(&key)
            };
            let mut f = p.clone();
            if !allowed("CIPP", "cipp") {
                f.cipp = None;
            }
            f.gdap.retain(|g| allowed("GDAP", &g.id));
            f.lighthouse.retain(|l| allowed("Lighthouse", &l.id));
            f
        })
        .collect();
    let by_id: BTreeMap<&str, &Group> = bp.groups.iter().map(|g| (g.id.as_str(), g)).collect();
    let mut relevant: BTreeSet<String> =
        personas.iter().flat_map(|p| p.group_ids.iter().cloned().chain(mappings_of(p).into_iter().map(|m| m.group_id))).collect();
    let mut q: VecDeque<String> = relevant.iter().cloned().collect();
    while let Some(id) = q.pop_front() {
        if let Some(g) = by_id.get(id.as_str()) {
            for n in g.nested_group_ids.iter().chain(g.pim.approver_group_id.iter()) {
                if relevant.insert(n.clone()) {
                    q.push_back(n.clone());
                }
            }
        }
    }
    let mut out = bp.clone();
    out.groups = bp.groups.iter().filter(|g| relevant.contains(&g.id)).cloned().collect();
    out.personas = personas;
    out.customer_profiles = vec![];
    out.access_policies = None;
    out
}
/// Excluded personas whose access still reaches the customer through shared or nested groups.
pub fn shared_access_findings(bp: &Blueprint, c: &Customer) -> Vec<String> {
    let eff = resolve(bp, Some(c));
    let active: Vec<Mapping> = eff.personas.iter().flat_map(mappings_of).collect();
    let active_keys: BTreeSet<String> = active.iter().map(Mapping::key).collect();
    let name = |id: &str| bp.groups.iter().find(|g| g.id == id).map_or(id.to_owned(), |g| g.name.clone());
    let mut out = BTreeSet::new();
    for p in &bp.personas {
        for m in mappings_of(p) {
            if active_keys.contains(&m.key()) {
                continue;
            }
            let rd = |x: &Mapping| x.role_definition_id.clone().unwrap_or_else(|| x.role.clone()).to_lowercase();
            if active.iter().any(|o| o.group_id == m.group_id && o.provider == m.provider && rd(o) == rd(&m)) {
                out.insert(format!("{} {} remains on {} through another persona.", m.provider, m.role, name(&m.group_id)));
            }
        }
        if !includes_persona(c, &p.id) {
            let reach: BTreeSet<&String> = active.iter().map(|m| &m.group_id).collect();
            for gid in &p.group_ids {
                let mut q = VecDeque::from([gid.clone()]);
                let mut seen = BTreeSet::new();
                while let Some(id) = q.pop_front() {
                    if !seen.insert(id.clone()) {
                        continue;
                    }
                    if reach.contains(&id) {
                        out.insert(format!(
                            "{} is excluded, but {} still carries customer access. Review group membership.",
                            p.name,
                            name(&id)
                        ));
                    }
                    if let Some(g) = bp.groups.iter().find(|g| g.id == id) {
                        q.extend(g.nested_group_ids.iter().cloned());
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}
