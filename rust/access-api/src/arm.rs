//! Azure Lighthouse subscription-deployment template. Group IDs are placeholders: nothing here
//! talks to a tenant. Output is for review, then deployment by the customer.
use crate::model::*;
use crate::validate::plan_lighthouse;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn iso(hours: f64) -> String {
    let m = (hours * 60.0).round() as i64;
    format!(
        "PT{}{}",
        if m / 60 > 0 { format!("{}H", m / 60) } else { String::new() },
        if m % 60 > 0 { format!("{}M", m % 60) } else { String::new() }
    )
}
fn param_key(id: &str, used: &mut BTreeSet<String>) -> String {
    let mut base: String = id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if !base.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
        base = format!("group_{base}");
    }
    let (mut cand, mut n) = (base.clone(), 2);
    while !used.insert(cand.clone()) {
        cand = format!("{base}_{n}");
        n += 1;
    }
    cand
}
pub struct Export {
    pub template: Value,
    pub included: usize,
    pub omitted: usize,
    pub duplicates: usize,
    pub separate_work: Vec<String>,
}
pub fn lighthouse_template(bp: &Blueprint) -> Export {
    let all: Vec<&Lighthouse> = bp.personas.iter().flat_map(|p| p.lighthouse.iter()).collect();
    let names: BTreeMap<&str, &str> = bp.groups.iter().map(|g| (g.id.as_str(), g.name.as_str())).collect();
    let mut separate = BTreeSet::new();
    let mut supported = vec![];
    for a in &all {
        let plan = plan_lighthouse(a);
        if let Some(s) = plan.separate {
            separate.insert(format!("{} / {}: {s}", names.get(a.group_id.as_str()).unwrap_or(&a.group_id.as_str()), a.role_name));
        }
        supported.extend(plan.authorization);
    }
    let mut seen = BTreeSet::new();
    let uniq: Vec<&Lighthouse> = supported
        .iter()
        .filter(|a| {
            let p = if a.access == "eligible" { a.access_policy.clone() } else { None };
            seen.insert(
                json!([
                    a.group_id,
                    a.role_definition_id,
                    a.access,
                    p.as_ref().map(|p| p.maximum_activation_hours),
                    p.as_ref().map(|p| p.require_mfa),
                    p.as_ref().map(|p| p.require_approval),
                    a.delegated_role_definition_ids
                ])
                .to_string(),
            )
        })
        .collect();
    let mut used = BTreeSet::new();
    let mut keys: BTreeMap<&str, String> = BTreeMap::new();
    for a in &uniq {
        if !keys.contains_key(a.group_id.as_str()) {
            keys.insert(&a.group_id, param_key(&a.group_id, &mut used));
        }
    }
    let defaults: Map<String, Value> = keys.values().map(|k| (k.clone(), json!("00000000-0000-0000-0000-000000000000"))).collect();
    let auth = |a: &Lighthouse| {
        let mut o = Map::new();
        o.insert("principalId".into(), json!(format!("[parameters('principalIds').{}]", keys[a.group_id.as_str()])));
        o.insert("principalIdDisplayName".into(), json!(names.get(a.group_id.as_str()).copied().unwrap_or(&a.group_id)));
        o.insert("roleDefinitionId".into(), json!(a.role_definition_id));
        if let Some(d) = &a.delegated_role_definition_ids {
            o.insert("delegatedRoleDefinitionIds".into(), json!(d));
        }
        o
    };
    let permanent: Vec<Value> = uniq.iter().filter(|a| a.access == "permanent").map(|a| Value::Object(auth(a))).collect();
    let eligible: Vec<Value> = uniq
        .iter()
        .filter(|a| a.access == "eligible")
        .map(|a| {
            let mut o = auth(a);
            let p = a.access_policy.clone().unwrap_or_default();
            let mut jit = Map::new();
            jit.insert("multiFactorAuthProvider".into(), json!(if p.require_mfa { "Azure" } else { "None" }));
            jit.insert("maximumActivationDuration".into(), json!(iso(p.maximum_activation_hours)));
            if p.require_approval {
                jit.insert(
                    "managedByTenantApprovers".into(),
                    json!([{"principalId":"[parameters('approverPrincipalId')]","principalIdDisplayName":"Managing tenant approver"}]),
                );
            }
            o.insert("justInTimeAccessPolicy".into(), Value::Object(jit));
            Value::Object(o)
        })
        .collect();
    let needs_approver = uniq.iter().any(|a| a.access == "eligible" && a.access_policy.as_ref().is_some_and(|p| p.require_approval));
    let mut params = Map::new();
    params.insert("mspOfferName".into(), json!({"type":"string","defaultValue":bp.settings.offer_name,"metadata":{"description":"Unique customer-visible name for this delegation."}}));
    params.insert("mspOfferDescription".into(), json!({"type":"string","defaultValue":bp.settings.offer_description,"metadata":{"description":"Customer-visible description of the managed service."}}));
    let mut tenant = json!({"type":"string","metadata":{"description":"Microsoft Entra tenant ID of the managing service provider."}});
    if !bp.settings.managing_tenant_id.is_empty() {
        tenant["defaultValue"] = json!(bp.settings.managing_tenant_id);
    }
    params.insert("managedByTenantId".into(), tenant);
    params.insert("principalIds".into(), json!({"type":"object","defaultValue":defaults,"metadata":{"description":"Replace each placeholder with the object ID of the named security group in the managing tenant."}}));
    if needs_approver {
        params.insert("approverPrincipalId".into(), json!({"type":"string","defaultValue":"00000000-0000-0000-0000-000000000000","metadata":{"description":"Object ID of a user or group that can approve eligible-role activation."}}));
    }
    let rid = "[resourceId('Microsoft.ManagedServices/registrationDefinitions', variables('mspRegistrationName'))]";
    let template = json!({
        "$schema":"https://schema.management.azure.com/schemas/2019-08-01/subscriptionDeploymentTemplate.json#",
        "contentVersion":"1.0.0.0","parameters":params,
        "variables":{"mspRegistrationName":"[guid(parameters('mspOfferName'))]","mspAssignmentName":"[guid(parameters('mspOfferName'))]"},
        "resources":[
            {"type":"Microsoft.ManagedServices/registrationDefinitions","apiVersion":"2022-10-01","name":"[variables('mspRegistrationName')]",
             "properties":{"registrationDefinitionName":"[parameters('mspOfferName')]","description":"[parameters('mspOfferDescription')]","managedByTenantId":"[parameters('managedByTenantId')]","authorizations":permanent,"eligibleAuthorizations":eligible}},
            {"type":"Microsoft.ManagedServices/registrationAssignments","apiVersion":"2022-10-01","name":"[variables('mspAssignmentName')]","dependsOn":[rid],"properties":{"registrationDefinitionId":rid}}
        ],
        "outputs":{"reviewSummary":{"type":"object","value":{"blueprint":bp.metadata.name,"permanentAuthorizations":permanent.len(),"eligibleAuthorizations":eligible.len(),
            "note":"Generated by Basyrix Access. Review and replace every zero GUID before deployment.","separateWork":separate.iter().collect::<Vec<_>>()}}}
    });
    Export {
        template,
        included: uniq.len(),
        omitted: all.len() - supported.len(),
        duplicates: supported.len() - uniq.len(),
        separate_work: separate.into_iter().collect(),
    }
}
