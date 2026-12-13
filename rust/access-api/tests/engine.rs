use access_api::model::*;
use access_api::{arm, diff, policy, posture, report, scope, validate};
use serde_json::json;

fn starter() -> Blueprint {
    serde_json::from_str(include_str!("../data/starter.json")).expect("starter parses")
}
fn titles(b: &Blueprint, sev: &str) -> Vec<String> {
    validate::validate(b).into_iter().filter(|i| i.severity == sev).map(|i| i.title).collect()
}

#[test]
fn starter_has_no_errors_and_reference_format_round_trips() {
    let b = starter();
    assert_eq!(titles(&b, "error"), Vec::<String>::new());
    let again: Blueprint = serde_json::from_str(&serde_json::to_string(&b).unwrap()).unwrap();
    assert_eq!(b, again);
}
#[test]
fn structural_errors_are_caught() {
    let mut b = starter();
    b.groups[0].nested_group_ids = vec![b.groups[0].id.clone()];
    b.groups[1].group_type = "microsoft365".into();
    b.personas[0].group_ids.push("missing".into());
    b.groups[2].pim.approver_group_id = Some("nope".into());
    let e = titles(&b, "error");
    for want in [
        "Group cannot contain itself",
        "Role-assignable group must be a security group",
        "Persona references a missing group",
        "Invalid PIM approver group",
        "Nested active groups are not supported",
    ] {
        assert!(e.iter().any(|t| t == want), "{want} missing from {e:?}");
    }
}
#[test]
fn cycles_are_reported_once() {
    let mut b = starter();
    b.groups[0].role_assignable = false;
    b.groups[3].role_assignable = false;
    b.groups[0].nested_group_ids = vec!["g-approvers".into()];
    b.groups[3].nested_group_ids = vec!["g-desk".into()];
    let n = titles(&b, "error").iter().filter(|t| *t == "Cyclic group nesting is not valid").count();
    assert_eq!(n, 1);
}
#[test]
fn privileged_roles_need_pim_and_conflicting_roles_are_flagged() {
    let mut b = starter();
    b.personas[0].gdap.push(Gdap {
        id: "x".into(),
        group_id: "g-soc-read".into(),
        role: "Global Administrator".into(),
        role_template_id: None,
    });
    b.personas[0].gdap.push(Gdap {
        id: "y".into(),
        group_id: "g-soc-read".into(),
        role: "Security Administrator".into(),
        role_template_id: None,
    });
    let w = titles(&b, "warning");
    assert!(w.contains(&"Privileged GDAP role without PIM".to_owned()));
    assert!(w.contains(&"Conflicting GDAP roles on one group".to_owned()));
    b.groups[1].pim.enabled = true;
    b.groups[1].pim.require_mfa = false;
    assert!(titles(&b, "error").contains(&"Privileged role activation without MFA".to_owned()));
}
#[test]
fn lighthouse_rules() {
    let mut b = starter();
    b.personas[1].lighthouse.push(Lighthouse {
        id: "owner".into(),
        group_id: "g-soc-read".into(),
        role_name: "Owner".into(),
        role_definition_id: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635".into(),
        ..Default::default()
    });
    b.personas[1].lighthouse.push(Lighthouse {
        id: "uaa".into(),
        group_id: "g-soc-read".into(),
        role_name: "UAA".into(),
        role_definition_id: "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9".into(),
        ..Default::default()
    });
    let e = titles(&b, "error");
    assert_eq!(e.iter().filter(|t| *t == "Unsupported Lighthouse role").count(), 2, "{e:?}");
}
#[test]
fn eligible_assignment_needs_standing_reader_and_policy() {
    let mut b = starter();
    b.personas[1].lighthouse.retain(|l| l.access == "eligible");
    assert!(titles(&b, "warning").contains(&"Eligible assignment needs standing read access".to_owned()));
    b.personas[1].lighthouse[0].access_policy = None;
    assert!(titles(&b, "error").contains(&"Eligible assignment needs an access policy".to_owned()));
}
#[test]
fn customer_policy_requires_every_reachable_group_to_declare_eligible_staff() {
    let mut b = starter();
    let c = b.customer_profiles[0].clone();
    let scoped = scope::resolve(&b, Some(&c));
    assert!(policy::customer_findings(&b, &c, &scoped).is_empty());
    b.groups[0].staff_eligibility = Some(Eligibility::Criteria(StaffCriteria { country_codes: vec!["US".into()], assurance_ids: vec![] }));
    b.groups[1].staff_eligibility = None;
    let scoped = scope::resolve(&b, Some(&c));
    let f = policy::customer_findings(&b, &c, &scoped);
    assert_eq!(f.len(), 2, "{f:?}");
    assert!(f.iter().any(|x| x.title == "Group audience is unrecorded"));
}
#[test]
fn explicit_selection_does_not_inherit_new_or_changed_mappings() {
    let mut b = starter();
    b.customer_profiles[0].access_selection = Some(scope::selection_of(&b.personas));
    assert_eq!(scope::resolve(&b, Some(&b.customer_profiles[0])).personas[1].lighthouse.len(), 2);
    b.personas[1].lighthouse.push(Lighthouse {
        id: "new".into(),
        group_id: "g-soc-read".into(),
        role_name: "Monitoring Reader".into(),
        role_definition_id: "43d0d8ad-25c7-4714-9337-8ba259a9fe05".into(),
        ..Default::default()
    });
    b.personas[1].lighthouse[1].access_policy.as_mut().unwrap().maximum_activation_hours = 8.0;
    let lh = &scope::resolve(&b, Some(&b.customer_profiles[0])).personas[1].lighthouse;
    assert_eq!(lh.len(), 1, "the changed and the new mapping both need explicit re-selection");
}
#[test]
fn lighthouse_template_maps_groups_to_placeholders_and_dedupes() {
    let mut b = starter();
    let dup = b.personas[1].lighthouse[0].clone();
    b.personas[1].lighthouse.push(Lighthouse { id: "dup".into(), ..dup });
    let x = arm::lighthouse_template(&b);
    assert_eq!((x.included, x.duplicates), (2, 1));
    let props = &x.template["resources"][0]["properties"];
    assert_eq!(props["authorizations"].as_array().unwrap().len(), 1);
    let el = &props["eligibleAuthorizations"][0];
    assert_eq!(el["justInTimeAccessPolicy"]["maximumActivationDuration"], "PT2H");
    assert_eq!(el["justInTimeAccessPolicy"]["multiFactorAuthProvider"], "Azure");
    assert!(x.template["parameters"]["approverPrincipalId"].is_object());
    assert!(x.template.to_string().contains("00000000-0000-0000-0000-000000000000"));
}
#[test]
fn diff_matches_by_id() {
    let a = starter();
    let mut b = a.clone();
    b.groups[0].pim.activation_hours = 4.0;
    b.groups.remove(3);
    b.groups[2].pim.approver_group_id = None;
    b.personas[0].name = "Service Desk".into();
    let d = diff::diff(&a, &b);
    assert!(d.iter().any(|c| c["id"] == "Groups:g-desk" && c["kind"] == "Changed" && c["fields"][0]["name"] == "pim.activationHours"));
    assert!(d.iter().any(|c| c["id"] == "Groups:g-approvers" && c["kind"] == "Removed"));
    assert!(!d.iter().any(|c| c["kind"] == "Added"));
}
#[test]
fn markdown_report_lists_mappings_and_findings() {
    let b = starter();
    let md = report::markdown(&b, b.customer_profiles.first());
    assert!(md.contains("Contoso Ltd (fictional)") && md.contains("Helpdesk Administrator") && md.contains("Virtual Machine Contributor"));
}
#[test]
fn identity_posture_finds_the_usual_m365_and_mssp_problems() {
    let s: posture::Snapshot = serde_json::from_value(json!({
        "tenant": "t1",
        "users": [
            {"id":"u1","upn":"a@x","kind":"member","enabled":true,"mfaRegistered":false,"roles":[{"name":"Global Administrator","assignment":"permanent"}]},
            {"id":"u2","upn":"g@ext","kind":"guest","enabled":true,"mfaRegistered":true,"lastSignInDays":200,"roles":[{"name":"User Administrator","assignment":"eligible"}]}
        ],
        "conditionalAccess": [{"id":"p1","name":"MFA","state":"reportOnly","requiresMfa":true,"appliesTo":"all"}],
        "gdap": [
            {"id":"r1","customer":"Contoso","status":"active","expiresInDays":10,"autoExtend":true,"roles":["Global Administrator","Helpdesk Administrator"]},
            {"id":"r2","customer":"Fabrikam","status":"expired","roles":[]}
        ],
        "apps": [{"id":"a1","name":"Sync","secretExpiresInDays":-3,"permissions":["Directory.ReadWrite.All"],"ownerCount":0}],
        "expected": {"Contoso": ["Helpdesk Administrator"]}
    })).unwrap();
    let f = posture::assess(&s);
    let rules: Vec<&str> = f.iter().map(|x| x.rule).collect();
    for r in [
        "IAM-002", "IAM-003", "IAM-004", "IAM-006", "IAM-010", "IAM-011", "IAM-012", "IAM-020", "IAM-021", "IAM-022", "IAM-023", "IAM-024",
        "IAM-030", "IAM-032",
    ] {
        assert!(rules.contains(&r), "{r} missing from {rules:?}");
    }
    assert!(posture::score(&f) < 20);
    let ev = posture::events("t1", "2026-01-01T00:00:00.000Z", &f);
    assert_eq!(ev.len(), f.len());
    assert!(ev.iter().any(|e| e["alert"] == true && e["Severity"] == "critical"));
}
#[test]
fn a_clean_tenant_scores_full_marks() {
    let s: posture::Snapshot = serde_json::from_value(json!({
        "tenant": "t", "users": [
            {"id":"b1","upn":"bg1@x","kind":"member","enabled":true,"mfaRegistered":true,"roles":[{"name":"Global Administrator","assignment":"permanent"}]},
            {"id":"b2","upn":"bg2@x","kind":"member","enabled":true,"mfaRegistered":true,"roles":[{"name":"Global Administrator","assignment":"permanent"}]}],
        "conditionalAccess": [{"id":"p","name":"MFA","state":"enabled","requiresMfa":true,"appliesTo":"all"},{"id":"q","name":"Legacy","state":"enabled","blocksLegacyAuth":true}]
    })).unwrap();
    assert_eq!(posture::assess(&s), vec![]);
}
