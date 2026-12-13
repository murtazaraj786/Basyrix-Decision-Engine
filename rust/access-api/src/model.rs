//! The blueprint document. Field names match the open MSP Access Blueprint format
//! (`accessblueprint.dev/v1`, MIT) so existing exports import unchanged.
use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "accessblueprint.dev/v1";
pub const KIND: &str = "MSPAccessBlueprint";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Pim {
    pub enabled: bool,
    pub activation_hours: f64,
    pub require_approval: bool,
    pub require_mfa: bool,
    pub require_justification: bool,
    pub require_ticket: Option<bool>,
    pub eligibility_days: Option<i64>,
    pub approver_group_id: Option<String>,
    pub approval_timeout_days: Option<i64>,
    pub active_assignment_days: Option<i64>,
    pub allow_permanent_eligibility: Option<bool>,
    pub allow_permanent_active_assignment: Option<bool>,
    pub policy_unrecorded: bool,
}
impl Default for Pim {
    fn default() -> Self {
        Pim {
            enabled: false,
            activation_hours: 1.0,
            require_approval: false,
            require_mfa: true,
            require_justification: true,
            require_ticket: None,
            eligibility_days: None,
            approver_group_id: None,
            approval_timeout_days: None,
            active_assignment_days: None,
            allow_permanent_eligibility: None,
            allow_permanent_active_assignment: None,
            policy_unrecorded: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StaffCriteria {
    pub country_codes: Vec<String>,
    pub assurance_ids: Vec<String>,
}

/// `"nested-only"` or a criteria object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Eligibility {
    Nested(String),
    Criteria(StaffCriteria),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub description: String,
    pub group_type: String,
    pub membership_type: String,
    pub role_assignable: bool,
    pub nested_group_ids: Vec<String>,
    pub pim: Pim,
    pub staff_audience: Option<String>,
    pub staff_eligibility: Option<Eligibility>,
    pub access_level: Option<String>,
    pub partner_center_role: Option<String>,
}
impl Default for Group {
    fn default() -> Self {
        Group {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            group_type: "security".into(),
            membership_type: "assigned".into(),
            role_assignable: false,
            nested_group_ids: vec![],
            pim: Pim::default(),
            staff_audience: None,
            staff_eligibility: None,
            access_level: None,
            partner_center_role: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cipp {
    pub group_id: String,
    pub custom_role: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Gdap {
    pub id: String,
    pub group_id: String,
    pub role: String,
    pub role_template_id: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LhPolicy {
    pub maximum_activation_hours: f64,
    pub require_mfa: bool,
    pub require_approval: bool,
}
impl Default for LhPolicy {
    fn default() -> Self {
        LhPolicy { maximum_activation_hours: 1.0, require_mfa: true, require_approval: false }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Lighthouse {
    pub id: String,
    pub group_id: String,
    pub role_name: String,
    pub role_definition_id: String,
    pub access: String,
    pub access_policy: Option<LhPolicy>,
    pub delegated_role_definition_ids: Option<Vec<String>>,
}
impl Default for Lighthouse {
    fn default() -> Self {
        Lighthouse {
            id: String::new(),
            group_id: String::new(),
            role_name: String::new(),
            role_definition_id: String::new(),
            access: "permanent".into(),
            access_policy: None,
            delegated_role_definition_ids: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Persona {
    pub id: String,
    pub name: String,
    pub description: String,
    pub access_level: String,
    pub group_ids: Vec<String>,
    pub cipp: Option<Cipp>,
    pub gdap: Vec<Gdap>,
    pub lighthouse: Vec<Lighthouse>,
}
impl Default for Persona {
    fn default() -> Self {
        Persona {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            access_level: "Reader".into(),
            group_ids: vec![],
            cipp: None,
            gdap: vec![],
            lighthouse: vec![],
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct MappingRef {
    pub persona_id: String,
    pub provider: String,
    pub id: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SelectedMapping {
    pub persona_id: String,
    pub provider: String,
    pub id: String,
    pub assignment_key: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Selection {
    pub persona_ids: Vec<String>,
    pub mappings: Vec<SelectedMapping>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Customer {
    pub id: String,
    pub name: String,
    pub description: String,
    pub access_policy_id: Option<String>,
    pub access_selection: Option<Selection>,
    pub excluded_persona_ids: Vec<String>,
    pub excluded_mappings: Vec<MappingRef>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CountryRequirement {
    pub country_code: String,
    pub assurance_ids: Vec<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PolicyCriteria {
    pub country_codes: Vec<String>,
    pub assurance_ids: Vec<String>,
    pub country_requirements: Vec<CountryRequirement>,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub criteria: PolicyCriteria,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Assurance {
    pub id: String,
    pub name: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Metadata {
    pub name: String,
    pub description: String,
    pub version: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub offer_name: String,
    pub offer_description: String,
    pub managing_tenant_id: String,
    pub cloud: String,
}
impl Default for Settings {
    fn default() -> Self {
        Settings { offer_name: String::new(), offer_description: String::new(), managing_tenant_id: String::new(), cloud: "public".into() }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Blueprint {
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub settings: Settings,
    pub groups: Vec<Group>,
    pub personas: Vec<Persona>,
    pub customer_profiles: Vec<Customer>,
    pub access_policies: Option<Vec<Policy>>,
    pub staff_assurances: Vec<Assurance>,
}
impl Default for Blueprint {
    fn default() -> Self {
        Blueprint {
            api_version: API_VERSION.into(),
            kind: KIND.into(),
            metadata: Metadata::default(),
            settings: Settings::default(),
            groups: vec![],
            personas: vec![],
            customer_profiles: vec![],
            access_policies: None,
            staff_assurances: vec![],
        }
    }
}

/// A flattened provider mapping, the unit that customers select and reviews attest.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Mapping {
    pub persona_id: String,
    pub provider: String,
    pub id: String,
    pub group_id: String,
    pub role: String,
    pub role_definition_id: Option<String>,
    pub access: Option<String>,
    pub policy: Option<LhPolicy>,
    pub delegated: Vec<String>,
}
impl Mapping {
    pub fn key(&self) -> String {
        serde_json::json!([self.persona_id, self.provider, self.id]).to_string()
    }
    pub fn assignment_key(&self) -> String {
        let mut d = self.delegated.clone();
        d.sort();
        serde_json::json!([
            self.group_id,
            self.role_definition_id.clone().unwrap_or_else(|| self.role.clone()),
            self.access,
            self.policy.as_ref().map(|p| p.maximum_activation_hours),
            self.policy.as_ref().map(|p| p.require_mfa),
            self.policy.as_ref().map(|p| p.require_approval),
            d
        ])
        .to_string()
    }
}
