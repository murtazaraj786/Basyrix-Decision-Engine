//! Role catalogues (Entra roles for GDAP, Azure built-ins for Lighthouse). Data: MIT, see
//! `data/LICENSE.msp-access-blueprint`. Refresh by replacing `data/role-catalogue.json`.
use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureRole {
    pub name: String,
    pub role_definition_id: String,
    pub category: String,
    pub status: String,
    #[serde(default)]
    pub grants_portal_read: bool,
    pub reason: Option<String>,
}
impl AzureRole {
    pub fn supported(&self) -> bool {
        self.status == "supported"
    }
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntraRole {
    pub name: String,
    pub template_id: String,
    pub privileged: bool,
    pub gdap_documented: bool,
}
#[derive(Debug, Deserialize)]
pub struct Catalogue {
    pub azure: Vec<AzureRole>,
    pub entra: Vec<EntraRole>,
}
pub fn catalogue() -> &'static Catalogue {
    static C: OnceLock<Catalogue> = OnceLock::new();
    C.get_or_init(|| serde_json::from_str(include_str!("../data/role-catalogue.json")).expect("bundled role catalogue"))
}
pub fn find_gdap(role: &str, template_id: Option<&str>) -> Option<&'static EntraRole> {
    let c = catalogue();
    match template_id.filter(|t| !t.trim().is_empty()) {
        Some(t) => c.entra.iter().find(|r| r.template_id.eq_ignore_ascii_case(t.trim())),
        None => c.entra.iter().find(|r| r.name.eq_ignore_ascii_case(role.trim())),
    }
}
pub fn find_azure(id: &str) -> Option<&'static AzureRole> {
    catalogue().azure.iter().find(|r| r.role_definition_id.eq_ignore_ascii_case(id.trim()))
}
pub const UAA: &str = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9";
pub const LA_READER: &str = "73c42c96-874c-492b-b04d-ab87d138a893";
pub const LA_CONTRIBUTOR: &str = "92aaf0da-9dab-42b6-94a3-d43ce8d16293";
