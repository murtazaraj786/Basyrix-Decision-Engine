//! Live collectors. Each reads one identity source with a read-only credential and produces a
//! posture snapshot. They only ever issue GET requests (plus the OAuth token POST), never follow
//! a link off the expected host, and report failures as status codes, never response bodies, so a
//! credential or tenant data cannot leak into logs or error messages.
use crate::catalog::catalogue;
use crate::net::{urlenc, Net, Outbound};
use crate::posture::{App, CaPolicy, GdapRel, LhReg, RoleHold, Snapshot, User};
use basyrix_http::Runtime;
use serde_json::Value;
use std::collections::BTreeMap;

pub const GRAPH: &str = "https://graph.microsoft.com";
pub const ARM: &str = "https://management.azure.com";
const MAX_PAGES: usize = 25;
const GRAPH_APP: &str = "00000003-0000-0000-c000-000000000000";
/// Graph application-permission role IDs that matter, from Microsoft's published permissions reference.
const HIGH_PERMS: &[(&str, &str)] = &[
    ("19dbc75e-c2e2-444c-a770-ec69d8559fc7", "Directory.ReadWrite.All"),
    ("9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8", "RoleManagement.ReadWrite.Directory"),
    ("e2a3a72e-5f79-4c64-b1b1-878b674786c9", "Mail.ReadWrite"),
    ("1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9", "Application.ReadWrite.All"),
    ("06b708a9-e830-4db3-a914-8e69da51d44f", "AppRoleAssignment.ReadWrite.All"),
    ("741f803b-c850-494e-b5df-cde7c675a1ca", "User.ReadWrite.All"),
];

pub struct Collected {
    pub snapshot: Snapshot,
    pub warnings: Vec<String>,
}
fn get(url: String, headers: Vec<(String, String)>) -> Outbound {
    Outbound { method: "GET", url, headers, body: None, service: None }
}
fn bearer(t: &str) -> Vec<(String, String)> {
    vec![("authorization".into(), format!("Bearer {t}")), ("accept".into(), "application/json".into())]
}
fn days_until<R: Runtime>(rt: &R, iso: &str) -> Option<i64> {
    let t = rt.parse_date(iso);
    (!t.is_nan()).then(|| ((t - rt.now_ms()) / 86_400_000.0).floor() as i64)
}
pub async fn oauth_token<N: Net>(net: &N, tenant: &str, client: &str, secret: &str, scope: &str) -> Result<String, String> {
    if !tenant.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') || tenant.is_empty() {
        return Err("tenant id is not valid".into());
    }
    let body =
        format!("client_id={}&client_secret={}&scope={}&grant_type=client_credentials", urlenc(client), urlenc(secret), urlenc(scope));
    let o = Outbound {
        method: "POST",
        url: format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"),
        headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
        body: Some(body),
        service: None,
    };
    let r = net.send(&o).await.map_err(|_| "token request failed".to_owned())?;
    if r.status != 200 {
        return Err(format!("token request was refused (HTTP {})", r.status));
    }
    serde_json::from_str::<Value>(&r.body)
        .ok()
        .and_then(|v| v["access_token"].as_str().map(str::to_owned))
        .ok_or_else(|| "token response had no access_token".to_owned())
}
/// What a delegated (GDAP) token request produced.
pub struct Delegated {
    pub access: String,
    /// A rotated refresh token to store in place of the old one, when Microsoft returned one.
    pub refresh: Option<String>,
}
fn token_error(status: u16, body: &str) -> String {
    // Only the error code is reported, never the description, which can echo request detail.
    let code = serde_json::from_str::<Value>(body).ok().and_then(|v| v["error"].as_str().map(str::to_owned)).unwrap_or_default();
    let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
    match code.as_str() {
        "invalid_grant" | "interaction_required" | "consent_required" => format!("the partner sign-in has expired, was revoked, or the customer has not consented ({code}). Sign in again on the partner connection"),
        "invalid_client" | "unauthorized_client" => format!("the application or its secret was refused ({code})"),
        "" => format!("token request was refused (HTTP {status})"),
        _ => format!("token request was refused (HTTP {status}, {code})"),
    }
}
async fn form_post<N: Net>(net: &N, tenant: &str, fields: &[(&str, &str)]) -> Result<Value, String> {
    if tenant.is_empty() || !tenant.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return Err("tenant id is not valid".into());
    }
    let body = fields.iter().map(|(k, v)| format!("{k}={}", urlenc(v))).collect::<Vec<_>>().join("&");
    let o = Outbound {
        method: "POST",
        url: format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"),
        headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
        body: Some(body),
        service: None,
    };
    let r = net.send(&o).await.map_err(|_| "token request failed".to_owned())?;
    if r.status != 200 {
        return Err(token_error(r.status, &r.body));
    }
    serde_json::from_str(&r.body).map_err(|_| "token response was not JSON".to_owned())
}
/// Redeems the partner's refresh token against a customer tenant. Under GDAP this yields a token holding the
/// roles the customer granted the partner's security groups.
pub async fn refresh_exchange<N: Net>(
    net: &N,
    customer_tenant: &str,
    client: &str,
    secret: &str,
    refresh: &str,
) -> Result<Delegated, String> {
    let v = form_post(
        net,
        customer_tenant,
        &[
            ("client_id", client),
            ("client_secret", secret),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("scope", &format!("{GRAPH}/.default")),
        ],
    )
    .await?;
    let access = v["access_token"].as_str().ok_or("token response had no access_token")?.to_owned();
    Ok(Delegated { access, refresh: v["refresh_token"].as_str().filter(|r| *r != refresh && !r.is_empty()).map(str::to_owned) })
}
/// Authorization-code exchange for the partner sign-in. Returns the refresh token.
pub async fn code_exchange<N: Net>(
    net: &N,
    partner_tenant: &str,
    client: &str,
    secret: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> Result<String, String> {
    let v = form_post(
        net,
        partner_tenant,
        &[
            ("client_id", client),
            ("client_secret", secret),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("code_verifier", verifier),
            ("scope", &format!("offline_access {GRAPH}/.default")),
        ],
    )
    .await?;
    v["refresh_token"]
        .as_str()
        .filter(|r| !r.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "Microsoft returned no refresh token. Check that offline_access is allowed for the application.".to_owned())
}
/// Follows `@odata.nextLink` (Graph) or `nextLink` (ARM) within `host` only.
async fn pages<N: Net>(net: &N, token: &str, first: String, host: &str) -> Result<Vec<Value>, u16> {
    let (mut url, mut out) = (first, vec![]);
    for _ in 0..MAX_PAGES {
        let r = net.send(&get(url.clone(), bearer(token))).await.map_err(|_| 0u16)?;
        if r.status != 200 {
            return Err(r.status);
        }
        let v: Value = serde_json::from_str(&r.body).map_err(|_| 502u16)?;
        out.extend(v["value"].as_array().cloned().unwrap_or_default());
        match v["@odata.nextLink"].as_str().or(v["nextLink"].as_str()) {
            Some(n) if n.starts_with(&format!("{host}/")) => url = n.to_owned(),
            _ => return Ok(out),
        }
    }
    Ok(out)
}
fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_owned()
}

/// Entra users, roles (permanent and eligible), MFA registration, Conditional Access, GDAP and apps.
/// `customer_tenant` is true when the app is consented in a customer's own tenant. GDAP relationships
/// live in the partner tenant, so they are not read there (they would only produce a 403 warning).
pub async fn microsoft_graph<N: Net, R: Runtime>(
    net: &N,
    rt: &R,
    tenant: &str,
    token: &str,
    name: &str,
    customer_tenant: bool,
) -> Collected {
    let mut warnings = vec![];
    let mut snap = Snapshot { tenant: name.to_owned(), ..Default::default() };
    macro_rules! fetch {
        ($label:expr, $url:expr) => {
            match pages(net, token, format!("{GRAPH}{}", $url), GRAPH).await {
                Ok(v) => v,
                Err(c) => {
                    warnings.push(format!("{}: HTTP {c}. Grant the read permission listed in the connector setup.", $label));
                    vec![]
                }
            }
        };
    }
    let mut users_raw = match pages(
        net,
        token,
        format!("{GRAPH}/v1.0/users?$select=id,userPrincipalName,userType,accountEnabled,signInActivity&$top=999"),
        GRAPH,
    )
    .await
    {
        Ok(v) => v,
        Err(_) => {
            warnings.push("Sign-in activity is unavailable (needs AuditLog.Read.All and Entra ID P1); dormancy rules are skipped.".into());
            vec![]
        }
    };
    if users_raw.is_empty() {
        users_raw = fetch!("users", "/v1.0/users?$select=id,userPrincipalName,userType,accountEnabled&$top=999");
    }
    let defs: BTreeMap<String, String> =
        fetch!("role definitions", "/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName")
            .iter()
            .map(|d| (s(d, "id"), s(d, "displayName")))
            .collect();
    let mut roles: BTreeMap<String, Vec<RoleHold>> = BTreeMap::new();
    for (path, kind) in [("roleAssignments", "permanent"), ("roleEligibilitySchedules", "eligible")] {
        for a in fetch!(path, format!("/v1.0/roleManagement/directory/{path}?$top=999")) {
            if let Some(n) = defs.get(&s(&a, "roleDefinitionId")) {
                roles.entry(s(&a, "principalId")).or_default().push(RoleHold { name: n.clone(), assignment: kind.into() });
            }
        }
    }
    let mfa: BTreeMap<String, bool> = fetch!("MFA registration", "/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999")
        .iter()
        .map(|r| (s(r, "id"), r["isMfaRegistered"].as_bool().unwrap_or(false)))
        .collect();
    snap.users = users_raw
        .iter()
        .map(|u| {
            let id = s(u, "id");
            let last = u["signInActivity"]["lastSuccessfulSignInDateTime"].as_str().or(u["signInActivity"]["lastSignInDateTime"].as_str());
            User {
                upn: s(u, "userPrincipalName"),
                kind: if s(u, "userType").eq_ignore_ascii_case("guest") { "guest".into() } else { "member".into() },
                enabled: u["accountEnabled"].as_bool().unwrap_or(true),
                mfa_registered: mfa.get(&id).copied(),
                last_sign_in_days: last.and_then(|l| days_until(rt, l)).map(|d| -d),
                roles: roles.remove(&id).unwrap_or_default(),
                id,
            }
        })
        .collect();
    snap.conditional_access = fetch!("Conditional Access", "/v1.0/identity/conditionalAccess/policies")
        .iter()
        .map(|p| {
            let builtin: Vec<&str> =
                p["grantControls"]["builtInControls"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            let apps: Vec<&str> =
                p["conditions"]["clientAppTypes"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            let include: Vec<&str> = p["conditions"]["users"]["includeUsers"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            CaPolicy {
                id: s(p, "id"),
                name: s(p, "displayName"),
                state: match p["state"].as_str() {
                    Some("enabled") => "enabled",
                    Some("enabledForReportingButNotEnforced") => "reportOnly",
                    _ => "disabled",
                }
                .into(),
                requires_mfa: builtin.contains(&"mfa") || p["grantControls"]["authenticationStrength"].is_object(),
                blocks_legacy_auth: builtin.contains(&"block") && (apps.contains(&"exchangeActiveSync") || apps.contains(&"other")),
                applies_to: if include.contains(&"All") { "all".into() } else { "some".into() },
                excluded_user_ids: p["conditions"]["users"]["excludeUsers"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
                    .unwrap_or_default(),
            }
        })
        .collect();
    let gdap_raw =
        if customer_tenant { vec![] } else { fetch!("GDAP relationships", "/v1.0/tenantRelationships/delegatedAdminRelationships") };
    snap.gdap = gdap_raw
        .iter()
        .map(|r| {
            let status = match r["status"].as_str() {
                Some("active") => "active",
                Some("expired" | "terminated") => "expired",
                _ => "other",
            };
            let role_names = r["accessDetails"]["unifiedRoles"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x["roleDefinitionId"].as_str())
                        .map(|id| {
                            catalogue()
                                .entra
                                .iter()
                                .find(|e| e.template_id.eq_ignore_ascii_case(id))
                                .map_or(id.to_owned(), |e| e.name.clone())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let ext = r["autoExtendDuration"].as_str().unwrap_or("PT0S");
            GdapRel {
                id: s(r, "id"),
                customer: r["customer"]["displayName"].as_str().unwrap_or("(unnamed customer)").to_owned(),
                status: status.into(),
                expires_in_days: r["endDateTime"].as_str().and_then(|e| days_until(rt, e)),
                auto_extend: !ext.is_empty() && ext != "PT0S",
                roles: role_names,
            }
        })
        .collect();
    snap.apps = fetch!("applications", "/v1.0/applications?$select=id,displayName,passwordCredentials,requiredResourceAccess&$top=999")
        .iter()
        .map(|a| {
            let secret_days = a["passwordCredentials"]
                .as_array()
                .and_then(|c| c.iter().filter_map(|x| x["endDateTime"].as_str().and_then(|e| days_until(rt, e))).min());
            let permissions = a["requiredResourceAccess"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["resourceAppId"] == GRAPH_APP)
                .flat_map(|r| r["resourceAccess"].as_array().cloned().unwrap_or_default())
                .filter(|x| x["type"] == "Role")
                .filter_map(|x| {
                    HIGH_PERMS
                        .iter()
                        .find(|(id, _)| x["id"].as_str().is_some_and(|i| i.eq_ignore_ascii_case(id)))
                        .map(|(_, n)| (*n).to_owned())
                })
                .collect();
            App { id: s(a, "id"), name: s(a, "displayName"), secret_expires_in_days: secret_days, permissions, owner_count: None }
        })
        .collect();
    let _ = tenant;
    Collected { snapshot: snap, warnings }
}

/// Azure Lighthouse delegations visible from the managed subscriptions (read: Reader on each).
pub async fn lighthouse<N: Net>(net: &N, token: &str, subs: &[(String, String)]) -> Collected {
    let (mut snap, mut warnings) = (Snapshot::default(), vec![]);
    for (sub, customer) in subs {
        let url = format!("{ARM}/subscriptions/{sub}/providers/Microsoft.ManagedServices/registrationAssignments?api-version=2022-10-01&$expandRegistrationDefinition=true");
        match pages(net, token, url, ARM).await {
            Err(c) => warnings.push(format!("Lighthouse {customer}: HTTP {c}. The app needs Reader on the subscription.")),
            Ok(items) => {
                for i in items {
                    let def = &i["properties"]["registrationDefinition"]["properties"];
                    let ids: Vec<String> = ["authorizations", "eligibleAuthorizations"]
                        .iter()
                        .flat_map(|k| def[k].as_array().cloned().unwrap_or_default())
                        .filter_map(|a| a["roleDefinitionId"].as_str().map(|r| r.rsplit('/').next().unwrap_or(r).to_lowercase()))
                        .collect();
                    snap.lighthouse.push(LhReg {
                        subscription: sub.clone(),
                        customer: customer.clone(),
                        offer: s(def, "registrationDefinitionName"),
                        role_definition_ids: ids,
                    });
                }
            }
        }
    }
    Collected { snapshot: snap, warnings }
}

/// CIPP tenants. The API shape is taken from CIPP's public documentation and is unverified.
pub async fn cipp<N: Net>(net: &N, base: &str, token: &str) -> Collected {
    let mut warnings = vec![];
    let mut snap = Snapshot::default();
    match net.send(&get(format!("{base}/api/ListTenants"), bearer(token))).await {
        Ok(r) if r.status == 200 => {
            let v: Value = serde_json::from_str(&r.body).unwrap_or_default();
            let items = v.as_array().cloned().or_else(|| v["Results"].as_array().cloned()).unwrap_or_default();
            snap.cipp_tenants =
                items.iter().filter_map(|t| t["displayName"].as_str().or(t["defaultDomainName"].as_str()).map(str::to_owned)).collect();
        }
        Ok(r) => warnings.push(format!("CIPP tenants: HTTP {}.", r.status)),
        Err(_) => warnings.push("CIPP tenants: request failed.".into()),
    }
    Collected { snapshot: snap, warnings }
}

/// Okta users and administrators. The API shape is taken from Okta's public documentation and is unverified.
pub async fn okta<N: Net, R: Runtime>(net: &N, rt: &R, base: &str, token: &str) -> Collected {
    let (mut snap, mut warnings) = (Snapshot::default(), vec![]);
    let h = vec![("authorization".to_owned(), format!("SSWS {token}")), ("accept".to_owned(), "application/json".to_owned())];
    let mut after = String::new();
    for _ in 0..5 {
        let url =
            format!("{base}/api/v1/users?limit=200{}", if after.is_empty() { String::new() } else { format!("&after={}", urlenc(&after)) });
        let Ok(r) = net.send(&get(url, h.clone())).await else {
            warnings.push("Okta users: request failed.".into());
            break;
        };
        if r.status != 200 {
            warnings.push(format!("Okta users: HTTP {}.", r.status));
            break;
        }
        let list: Vec<Value> = serde_json::from_str(&r.body).unwrap_or_default();
        for u in &list {
            snap.users.push(User {
                id: s(u, "id"),
                upn: u["profile"]["login"].as_str().unwrap_or_default().to_owned(),
                kind: "member".into(),
                enabled: u["status"] == "ACTIVE",
                mfa_registered: None,
                last_sign_in_days: u["lastLogin"].as_str().and_then(|l| days_until(rt, l)).map(|d| -d),
                roles: vec![],
            });
        }
        if list.len() < 200 {
            break;
        }
        after = s(list.last().unwrap_or(&Value::Null), "id");
    }
    match net.send(&get(format!("{base}/api/v1/iam/assignees/users"), h)).await {
        Ok(r) if r.status == 200 => {
            let v: Value = serde_json::from_str(&r.body).unwrap_or_default();
            for a in v["value"].as_array().into_iter().flatten() {
                if let Some(u) = snap.users.iter_mut().find(|u| u.id == s(a, "id")) {
                    u.roles.push(RoleHold { name: "Okta administrator (role not itemised)".into(), assignment: "permanent".into() });
                }
            }
        }
        Ok(r) => warnings.push(format!("Okta administrators: HTTP {}.", r.status)),
        Err(_) => warnings.push("Okta administrators: request failed.".into()),
    }
    Collected { snapshot: snap, warnings }
}

pub fn merge(into: &mut Snapshot, from: Snapshot) {
    if into.tenant.is_empty() {
        into.tenant = from.tenant;
    }
    into.users.extend(from.users);
    into.conditional_access.extend(from.conditional_access);
    into.gdap.extend(from.gdap);
    into.apps.extend(from.apps);
    into.lighthouse.extend(from.lighthouse);
    into.cipp_tenants.extend(from.cipp_tenants);
}
