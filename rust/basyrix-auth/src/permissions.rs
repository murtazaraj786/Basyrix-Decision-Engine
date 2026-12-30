//! The role to surface access matrix: what each kind of user may do, on which product.
//!
//! A port of `services/shared/auth/permissions.ts`. Authentication answers "who is this?"; this
//! module answers "are they allowed?". The matrix and every rule here must stay identical to the
//! TypeScript file for as long as both are deployed: `tests/vectors.rs` checks this module
//! against grants and decisions the TypeScript code produced.

use std::collections::BTreeSet;

use basyrix_http::{Object, Raw, Reply};

use crate::middleware::{AuthContext, Kind};

/// The nine product surfaces. Each backend service maps to exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Secops,
    Council,
    Automation,
    Deceng,
    Atlas,
    Mail,
    Spyshield,
    Operate,
    Code,
}

impl Surface {
    pub const ALL: [Surface; 9] = [
        Surface::Secops,
        Surface::Council,
        Surface::Automation,
        Surface::Deceng,
        Surface::Atlas,
        Surface::Mail,
        Surface::Spyshield,
        Surface::Operate,
        Surface::Code,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Secops => "secops",
            Surface::Council => "council",
            Surface::Automation => "automation",
            Surface::Deceng => "deceng",
            Surface::Atlas => "atlas",
            Surface::Mail => "mail",
            Surface::Spyshield => "spyshield",
            Surface::Operate => "operate",
            Surface::Code => "code",
        }
    }

    /// The actions a grant on this surface can name (`SURFACE_ACTIONS`). `write` expands to all
    /// of them.
    pub fn actions(self) -> &'static [Action] {
        match self {
            Surface::Secops | Surface::Automation => &[Action::Read, Action::Write, Action::Execute],
            Surface::Council => &[Action::Read, Action::Write, Action::Deliberate],
            Surface::Deceng | Surface::Atlas | Surface::Mail | Surface::Spyshield => &[Action::Read, Action::Write],
            Surface::Operate => &[Action::Read, Action::Write, Action::Approve, Action::Execute],
            Surface::Code => &[Action::Read, Action::Write, Action::Approve],
        }
    }
}

/// `read` and `write` are what the matrix stores. `execute` runs a workflow or automation,
/// `deliberate` spends model tokens on a Council deliberation, `approve` signs off an Operate
/// decision. Each is a separate authority from editing, so an API key can hold one without `write`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    Write,
    Execute,
    Deliberate,
    Approve,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Write => "write",
            Action::Execute => "execute",
            Action::Deliberate => "deliberate",
            Action::Approve => "approve",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

use Access::{Read as R, Write as W};
use Surface::{Atlas, Automation, Code, Council, Deceng, Mail, Operate, Secops, Spyshield};

/// `MATRIX`. An absent surface means no access at all (403), not "read". The reasoning behind
/// each role lives in permissions.ts and is not repeated here; what matters in this file is
/// that the entries match.
fn matrix(role: &str) -> &'static [(Surface, Access)] {
    match role {
        "admin" => {
            &[(Secops, W), (Council, W), (Automation, W), (Deceng, W), (Atlas, W), (Mail, W), (Spyshield, W), (Operate, W), (Code, W)]
        }
        "tenant_admin" => &[(Secops, W), (Council, W), (Automation, W), (Deceng, W), (Atlas, W), (Spyshield, W), (Operate, W), (Code, W)],
        "mail" => &[(Mail, W)],
        "customer" => &[(Secops, W), (Council, W), (Automation, W), (Deceng, W), (Atlas, W), (Spyshield, W)],
        "enterprise_customer" => &[(Secops, W), (Council, W), (Automation, W), (Deceng, W), (Atlas, W), (Spyshield, W), (Code, W)],
        "shield_atlas" => &[(Atlas, W), (Spyshield, W)],
        "atlas_pro" => &[(Atlas, W)],
        "demo" => &[(Secops, R), (Council, R), (Automation, R), (Deceng, R), (Atlas, R), (Spyshield, R), (Code, R)],
        "spyshield" | "spyshield_pro" => &[(Spyshield, W)],
        "operate" => &[(Operate, W)],
        "operate_approver" => &[(Operate, R)],
        "code" => &[(Code, W)],
        "code_approver" => &[(Code, R)],
        "atlas" => &[(Secops, R), (Automation, R), (Deceng, R), (Atlas, W)],
        "soc" => &[(Atlas, W)],
        "guest" => &[(Atlas, R)],
        "pending" => &[(Atlas, R), (Spyshield, W)],
        _ => &[],
    }
}

/// `EXTRA_GRANTS`: single actions a role holds beyond its read/write level.
fn extra_grants(role: &str) -> &'static [&'static str] {
    match role {
        "operate_approver" => &["operate:approve"],
        "code_approver" => &["code:approve"],
        _ => &[],
    }
}

/// Only this role sees across tenant boundaries: the Basyrix platform operator.
const CROSS_TENANT_ROLES: [&str; 1] = ["admin"];

/// What self-service signup may request.
pub const ASSIGNABLE_ROLES: [&str; 1] = ["shield_atlas"];

/// Roles that unlock Basyrix Shield for business.
pub const BUSINESS_ROLES: [&str; 4] = ["admin", "tenant_admin", "customer", "enterprise_customer"];

pub fn has_business_access(roles: &[String]) -> bool {
    roles.iter().any(|role| BUSINESS_ROLES.contains(&role.as_str()))
}

pub fn is_assignable_role(value: &str) -> bool {
    ASSIGNABLE_ROLES.contains(&value)
}

pub fn can_manage_users(roles: &[String]) -> bool {
    roles.iter().any(|role| role == "admin" || role == "tenant_admin")
}

/// The grants a set of roles confers, as sorted `"<surface>:<action>"` strings. A `write` entry
/// expands to every action defined for that surface.
pub fn grants_for_roles(roles: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for role in roles {
        for (surface, access) in matrix(role) {
            match access {
                Access::Write => {
                    for action in surface.actions() {
                        out.insert(format!("{}:{}", surface.as_str(), action.as_str()));
                    }
                }
                Access::Read => {
                    out.insert(format!("{}:read", surface.as_str()));
                }
            }
        }
        for grant in extra_grants(role) {
            out.insert((*grant).to_owned());
        }
    }
    out.into_iter().collect()
}

/// `grant.split(":")` destructured into its first two parts, as JavaScript does it: a grant with
/// no colon has no action, and anything after a second colon is ignored.
fn split_grant(grant: &str) -> (&str, Option<&str>) {
    let mut parts = grant.split(':');
    (parts.next().unwrap_or(""), parts.next())
}

/// Whether a grant list permits an action. One implication only: any grant on a surface implies
/// read. Everything else is an exact match, so `secops:execute` does not confer `secops:write`.
/// `action` is `None` where the TypeScript passes `undefined` (see [`intersect_grants`]).
pub fn grant_allows(grants: &[String], surface: &str, action: Option<&str>) -> bool {
    grants.iter().any(|grant| {
        let (grant_surface, grant_action) = split_grant(grant);
        if grant_surface != surface {
            return false;
        }
        action == Some("read") || grant_action == action
    })
}

pub fn can_access(roles: &[String], surface: Surface, need: Action) -> bool {
    grant_allows(&grants_for_roles(roles), surface.as_str(), Some(need.as_str()))
}

/// Expands `*` sugar into concrete grants, drops actions the surface does not define, and
/// de-duplicates. Nothing containing a wildcard is returned.
pub fn expand_grants(requested: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in requested {
        let (surface_input, action_input) = split_grant(raw);
        let Some(action_input) = action_input.filter(|a| !a.is_empty()) else { continue };
        if surface_input.is_empty() {
            continue;
        }
        for surface in Surface::ALL.iter().filter(|s| surface_input == "*" || s.as_str() == surface_input) {
            let available = surface.actions();
            for action in available.iter().filter(|a| action_input == "*" || a.as_str() == action_input) {
                out.insert(format!("{}:{}", surface.as_str(), action.as_str()));
                if *action == Action::Write {
                    for implied in available {
                        out.insert(format!("{}:{}", surface.as_str(), implied.as_str()));
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// The subset of `grants` that `ceiling` also permits. Clamps an API key to its owner's current
/// roles, so demoting the owner narrows the key.
pub fn intersect_grants(grants: &[String], ceiling: &[String]) -> Vec<String> {
    grants
        .iter()
        .filter(|grant| {
            let (surface, action) = split_grant(grant);
            grant_allows(ceiling, surface, action)
        })
        .cloned()
        .collect()
}

pub fn is_cross_tenant(roles: &[String]) -> bool {
    roles.iter().any(|role| CROSS_TENANT_ROLES.contains(&role.as_str()))
}

/// The tenant a query is restricted to, or `None` meaning every tenant (platform operators only).
pub fn tenant_filter(auth: &AuthContext) -> Option<&str> {
    if is_cross_tenant(&auth.roles) {
        None
    } else {
        Some(&auth.tenant_id)
    }
}

fn denied(status: u16, detail: &str, surface: Surface, need: Action) -> Reply {
    let mut body = Object::new();
    body.set("detail", Raw::string(detail)).set("surface", Raw::string(surface.as_str())).set("required", Raw::string(need.as_str()));
    Reply::json(status, body.to_json())
}

/// Two gates, both of which must pass: the identity's roles, then (for a scoped API key) its
/// grants. 401 for an anonymous caller, who might succeed after signing in; 403 for anyone else.
pub fn require_surface_access(auth: &AuthContext, surface: Surface, need: Action) -> Option<Reply> {
    if !can_access(&auth.roles, surface, need) {
        return Some(if auth.kind == Kind::Guest {
            denied(401, "sign in to access this", surface, need)
        } else {
            denied(403, "your account does not have access to this", surface, need)
        });
    }
    if let Some(grants) = &auth.grants {
        if !grant_allows(grants, surface.as_str(), Some(need.as_str())) {
            return Some(denied(403, "this API key's scope does not cover this", surface, need));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn identity(kind: Kind, role_names: &[&str], grants: Option<&[&str]>) -> AuthContext {
        AuthContext {
            tenant_id: "tenant-a".into(),
            roles: roles(role_names),
            subject: "s".into(),
            correlation_id: "c".into(),
            kind,
            grants: grants.map(roles),
        }
    }

    #[test]
    fn write_expands_to_every_action_on_the_surface() {
        assert_eq!(grants_for_roles(&roles(&["operate"])), ["operate:approve", "operate:execute", "operate:read", "operate:write"]);
        assert_eq!(grants_for_roles(&roles(&["operate_approver"])), ["operate:approve", "operate:read"]);
        assert_eq!(grants_for_roles(&roles(&["guest"])), ["atlas:read"]);
        assert_eq!(grants_for_roles(&roles(&["nobody"])), Vec::<String>::new());
    }

    #[test]
    fn roles_union() {
        let grants = grants_for_roles(&roles(&["shield_atlas", "mail"]));
        assert_eq!(grants, ["atlas:read", "atlas:write", "mail:read", "mail:write", "spyshield:read", "spyshield:write"]);
    }

    #[test]
    fn any_grant_implies_read_and_nothing_else() {
        let run_only = roles(&["automation:execute"]);
        assert!(grant_allows(&run_only, "automation", Some("read")));
        assert!(grant_allows(&run_only, "automation", Some("execute")));
        assert!(!grant_allows(&run_only, "automation", Some("write")));
        assert!(!grant_allows(&run_only, "secops", Some("read")));
    }

    #[test]
    fn demo_reads_and_customer_writes_automation() {
        assert!(can_access(&roles(&["demo"]), Surface::Automation, Action::Read));
        assert!(!can_access(&roles(&["demo"]), Surface::Automation, Action::Write));
        assert!(!can_access(&roles(&["demo"]), Surface::Automation, Action::Execute));
        assert!(can_access(&roles(&["customer"]), Surface::Automation, Action::Execute));
        assert!(!can_access(&roles(&["shield_atlas"]), Surface::Automation, Action::Read));
        assert!(!can_access(&roles(&["guest"]), Surface::Automation, Action::Read));
    }

    #[test]
    fn intersect_clamps_to_the_ceiling() {
        let ceiling = grants_for_roles(&roles(&["demo"]));
        assert_eq!(intersect_grants(&roles(&["automation:execute", "automation:read"]), &ceiling), ["automation:read"]);
        assert_eq!(intersect_grants(&roles(&["mail:read"]), &ceiling), Vec::<String>::new());
    }

    #[test]
    fn expand_handles_wildcards_and_drops_unknown_actions() {
        assert_eq!(expand_grants(&roles(&["automation:*"])), ["automation:execute", "automation:read", "automation:write"]);
        assert_eq!(expand_grants(&roles(&["council:write"])), ["council:deliberate", "council:read", "council:write"]);
        assert_eq!(expand_grants(&roles(&["atlas:execute", "nope:read", "atlas", ":read", "atlas:"])), Vec::<String>::new());
        assert_eq!(expand_grants(&roles(&["*:*"])).len(), 24);
    }

    #[test]
    fn only_admin_is_cross_tenant() {
        assert_eq!(tenant_filter(&identity(Kind::Session, &["admin"], None)), None);
        assert_eq!(tenant_filter(&identity(Kind::Session, &["tenant_admin"], None)), Some("tenant-a"));
        assert_eq!(tenant_filter(&identity(Kind::Guest, &["guest"], None)), Some("tenant-a"));
    }

    #[test]
    fn denials_name_the_surface_and_the_action() {
        let guest = require_surface_access(&identity(Kind::Guest, &["guest"], None), Surface::Automation, Action::Read).unwrap();
        assert_eq!(guest.status, 401);
        assert_eq!(guest.body, r#"{"detail":"sign in to access this","surface":"automation","required":"read"}"#);

        let demo = require_surface_access(&identity(Kind::Session, &["demo"], None), Surface::Automation, Action::Write).unwrap();
        assert_eq!(demo.status, 403);
        assert_eq!(demo.body, r#"{"detail":"your account does not have access to this","surface":"automation","required":"write"}"#);

        let scoped = identity(Kind::ApiKey, &["customer"], Some(&["automation:execute"]));
        let key = require_surface_access(&scoped, Surface::Automation, Action::Write).unwrap();
        assert_eq!(key.status, 403);
        assert_eq!(key.body, r#"{"detail":"this API key's scope does not cover this","surface":"automation","required":"write"}"#);
        assert!(require_surface_access(&scoped, Surface::Automation, Action::Execute).is_none());
        assert!(require_surface_access(&scoped, Surface::Automation, Action::Read).is_none());
    }
}
