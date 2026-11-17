use super::*;
use basyrix_auth::store::{get_user_by_id, UserStatus};
pub const NATIVE: &[&str] =
    &["entra-signins", "microsoft-365", "defender", "azure-sentinel", "aws-cloudtrail", "gcp-logging", "mimecast", "okta", "webhook"];
const PUBLIC_CONNECTION: &str = "id,provider,label,config,revision,status,last_ms,error_code,due_ms,created_ms";
pub fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.split('-').map(str::len).collect::<Vec<_>>() == [8, 4, 4, 4, 12]
        && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}
fn plain(s: &str) -> bool {
    !s.is_empty() && s.len() < 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.()".contains(&b))
}
pub fn checked_config(provider: &str, input: &Value, secrets: &Value) -> Result<Value, &'static str> {
    if !input.is_object() || !secrets.is_object() || secrets.to_string().len() > 32768 {
        return Err("config and secrets must be objects");
    }
    let mut config = json!({});
    let fields: &[&str] = match provider {
        "entra-signins" | "defender" => &["tenant_id", "client_id"],
        "microsoft-365" => &["tenant_id", "client_id", "content_type"],
        "azure-sentinel" => &["tenant_id", "client_id", "subscription_id", "resource_group", "workspace", "workspace_id"],
        "aws-cloudtrail" => &["region", "access_key_id"],
        "gcp-logging" => &["project_id", "client_email"],
        "mimecast" => &["region", "application_id"],
        "okta" => &["domain"],
        "webhook" => &["source"],
        _ => return Err("choose a built-in provider or an SDK/webhook source"),
    };
    for key in fields {
        if let Some(v) = input.get(*key) {
            let Some(s) = v.as_str().filter(|s| s.len() <= 256 && !s.chars().any(char::is_control)) else {
                return Err("invalid configuration field");
            };
            config[*key] = json!(s);
        }
    }
    let get = |k: &str| config[k].as_str().unwrap_or("");
    if matches!(provider, "entra-signins" | "microsoft-365" | "defender" | "azure-sentinel")
        && (!uuid(get("tenant_id")) || !uuid(get("client_id")))
    {
        return Err("Microsoft tenant and client IDs must be UUIDs");
    }
    if provider == "azure-sentinel"
        && (!uuid(get("subscription_id"))
            || !plain(get("resource_group"))
            || !plain(get("workspace"))
            || (!get("workspace_id").is_empty() && !uuid(get("workspace_id"))))
    {
        return Err("choose a valid subscription, resource group and workspace");
    }
    if provider == "microsoft-365"
        && !matches!(get("content_type"), "Audit.General" | "Audit.Exchange" | "Audit.SharePoint" | "Audit.AzureActiveDirectory")
    {
        return Err("choose an available Microsoft 365 audit content type");
    }
    if provider == "aws-cloudtrail" {
        let region = get("region");
        let chunks = region.split('-').collect::<Vec<_>>();
        if chunks.len() != 3
            || !matches!(chunks[0], "us" | "eu" | "ap" | "sa" | "ca" | "me" | "af" | "il" | "mx")
            || !chunks[1].bytes().all(|b| b.is_ascii_lowercase())
            || !chunks[2].bytes().all(|b| b.is_ascii_digit())
            || !plain(get("access_key_id"))
        {
            return Err("invalid AWS commercial region or access key ID");
        }
    }
    if provider == "gcp-logging"
        && (!get("project_id").bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || get("project_id").len() < 3
            || !get("client_email").ends_with(".iam.gserviceaccount.com"))
    {
        return Err("use a Google project ID and service-account email");
    }
    if provider == "mimecast" && !matches!(get("region"), "eu" | "us" | "us2" | "de" | "ca" | "za" | "au") {
        return Err("choose a Mimecast API region");
    }
    if provider == "okta" {
        let host = get("domain");
        if !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
            || !([".okta.com", ".oktapreview.com", ".okta-emea.com"].iter().any(|s| host.ends_with(s)))
            || host.contains("..")
            || host.len() < 10
        {
            return Err("use your tenant's canonical Okta domain without a scheme or path");
        }
    }
    if provider == "webhook" && !slug(get("source")) {
        return Err("choose a source slug of 3-80 lowercase letters, numbers and hyphens");
    }
    let required: &[&str] = match provider {
        "entra-signins" | "microsoft-365" | "defender" | "azure-sentinel" => &["client_secret"],
        "aws-cloudtrail" => &["secret_access_key"],
        "gcp-logging" => &["private_key"],
        "mimecast" => &["application_key", "access_key", "secret_key"],
        "okta" => &["api_token"],
        _ => &[],
    };
    if required.iter().any(|k| secrets[*k].as_str().is_none_or(|s| s.is_empty() || s.len() > 16384 || s.contains('\0'))) {
        return Err("required provider credentials are missing or oversized");
    }
    Ok(config)
}
fn aad(tenant: &str, owner: &str, id: &str, revision: i64) -> String {
    format!("basyrix-hub\0{tenant}\0{owner}\0{id}\0{revision}")
}
fn header(response: &HttpResponse, name: &str) -> String {
    response.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
}
pub fn checked_next(url: &str, origin: &str, path: &str) -> Result<String, Fault> {
    if url.starts_with(&format!("{origin}{path}")) && !url.contains('#') && !url.chars().any(char::is_control) && url.len() <= 8192 {
        Ok(url.to_owned())
    } else {
        Err(Fault::new("provider returned an out-of-scope pagination URL"))
    }
}
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}
fn body_json(r: &HttpResponse) -> Result<Value, Fault> {
    serde_json::from_str(&r.body).map_err(|_| Fault::new("provider response is not JSON"))
}
fn object(s: &Value, k: &str) -> String {
    s[k].as_str().unwrap_or("").to_owned()
}
pub struct Batch {
    pub events: Vec<Value>,
    pub checkpoint: Value,
}
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    pub async fn owner_active(&self, row: &Value, atlas: bool) -> Result<bool, Fault> {
        let Some(u) = get_user_by_id(self.app.auth_db, self.app.rt, row["owner"].as_str().unwrap_or("")).await? else { return Ok(false) };
        if u.status != UserStatus::Active || u.tenant_id != row["tenant_id"].as_str().unwrap_or("") {
            return Ok(false);
        }
        let a = AuthContext {
            tenant_id: u.tenant_id,
            subject: u.id,
            roles: u.roles,
            kind: Kind::Session,
            correlation_id: String::new(),
            grants: None,
        };
        Ok(if atlas {
            paid(&a) && require_surface_access(&a, Surface::Atlas, Action::Write).is_none()
        } else {
            enterprise(&a) && require_surface_access(&a, Surface::Secops, Action::Write).is_none()
        })
    }
    pub async fn connection(&self, a: &AuthContext, id: &str) -> Result<Option<Value>, Fault> {
        Ok(self
            .app
            .db
            .first(
                "SELECT * FROM hub_connections WHERE id=? AND tenant_id=? AND (owner=? OR ?=1)",
                &[Bind::text(id), Bind::text(&a.tenant_id), Bind::text(&a.subject), Bind::int(i64::from(admin(a)))],
            )
            .await?
            .as_ref()
            .map(value))
    }
    pub async fn secrets(&self, row: &Value) -> Result<Value, Fault> {
        let raw = self
            .services
            .open(
                &aad(&object(row, "tenant_id"), &object(row, "owner"), &object(row, "id"), row["revision"].as_i64().unwrap_or(0)),
                row["secrets"].as_str().unwrap_or(""),
            )
            .await?;
        serde_json::from_str(&raw).map_err(|_| Fault::new("connection credentials cannot be decoded"))
    }
    pub async fn connections(&self, a: &AuthContext, method: &str, parts: &[&str], input: &Value) -> Result<Reply, Fault> {
        let now = self.app.rt.now_ms() as i64;
        if method == "GET" && parts == ["runs"] {
            let rows=self.app.db.all("SELECT connection_id,status,accepted,code,created_ms FROM hub_runs WHERE tenant_id=? ORDER BY created_ms DESC LIMIT 100",&[Bind::text(&a.tenant_id)]).await?;
            return Ok(output(200, json!({"runs":rows.iter().map(value).collect::<Vec<_>>()})));
        }
        match (method, parts) {
            ("GET", ["connections"]) => {
                let rows=self.app.db.all(&format!("SELECT {PUBLIC_CONNECTION} FROM hub_connections WHERE tenant_id=? AND (owner=? OR ?=1) ORDER BY created_ms DESC LIMIT 100"),&[Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::int(i64::from(admin(a)))]).await?;
                Ok(output(200, json!({"connections":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["connections"]) => {
                let Some(provider) = field(input, "provider", 80).filter(|p| NATIVE.contains(p)) else {
                    return Ok(Reply::detail(400, "choose a supported provider or webhook"));
                };
                let Some(label) = field(input, "label", 120) else { return Ok(Reply::detail(400, "connection name is required")) };
                let mut secrets = input.get("secrets").cloned().unwrap_or(json!({}));
                let config = match checked_config(provider, &input["config"], &secrets) {
                    Ok(c) => c,
                    Err(e) => return Ok(Reply::detail(400, e)),
                };
                let id = self.app.rt.random_uuid();
                let mut token = Value::Null;
                if provider == "webhook" {
                    let generated = self.services.operation("random", json!({"bytes":32})).await?;
                    let Some(t) = generated.as_str().filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
                        return Err(Fault::new("credential generation failed"));
                    };
                    secrets = json!({"token_hash":self.app.crypto.sha256_hex(t).await?});
                    token = json!(t);
                }
                let sealed = self.services.seal(&aad(&a.tenant_id, &a.subject, &id, 1), &secrets.to_string()).await?;
                self.app.db.run("INSERT INTO hub_connections(id,tenant_id,owner,provider,label,config,secrets,revision,status,due_ms,created_ms) VALUES(?,?,?,?,?,?,?,1,'paused',?,?)",&[Bind::text(&id),Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::text(provider),Bind::text(label),Bind::text(config.to_string()),Bind::text(sealed),Bind::int(now),Bind::int(now)]).await?;
                self.audit(a, "connection.created", &id).await?;
                Ok(output(
                    201,
                    json!({"id":id,"revision":1,"status":"paused","webhook_token":token,"webhook_url":if provider=="webhook"{Some(format!("https://secops-data-rs.basyrix.workers.dev/hub/v1/receive/{id}"))}else{None}}),
                ))
            }
            ("POST", ["connections", id, "rotate"]) => {
                let Some(row) = self.connection(a, id).await? else { return Ok(Reply::not_found()) };
                let Some(rev) = input["revision"].as_i64().filter(|r| Some(*r) == row["revision"].as_i64()) else {
                    return Ok(Reply::detail(409, "reload the current connection revision"));
                };
                let p = object(&row, "provider");
                if p == "webhook" {
                    return Ok(Reply::detail(400, "recreate this webhook to issue a new one-time token"));
                }
                let config: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                let config = match checked_config(&p, &config, &input["secrets"]) {
                    Ok(c) => c,
                    Err(e) => return Ok(Reply::detail(400, e)),
                };
                let sealed =
                    self.services.seal(&aad(&a.tenant_id, &object(&row, "owner"), id, rev + 1), &input["secrets"].to_string()).await?;
                let changed=self.app.db.first("UPDATE hub_connections SET secrets=?,config=?,revision=revision+1,status='paused',lease_token='',lease_until=0,error_code='' WHERE id=? AND tenant_id=? AND revision=? RETURNING revision",&[Bind::text(sealed),Bind::text(config.to_string()),Bind::text(*id),Bind::text(&a.tenant_id),Bind::int(rev)]).await?;
                self.audit(a, "connection.rotated", id).await?;
                Ok(match changed {
                    Some(r) => output(200, value(&r)),
                    None => Reply::detail(409, "connection changed during rotation"),
                })
            }
            ("POST", ["connections", id, "test"]) => {
                let Some(row) = self.connection(a, id).await? else { return Ok(Reply::not_found()) };
                let result = if row["provider"] == "webhook" {
                    Ok(Batch { events: vec![], checkpoint: json!({}) })
                } else {
                    self.page(&row, &json!({}), true).await
                };
                let good = result.is_ok();
                let code = if good { "verified" } else { "connection_test_failed" };
                self.app.db.run("UPDATE hub_connections SET status=CASE WHEN ?=1 THEN CASE WHEN status='enabled' THEN 'enabled' ELSE 'ready' END ELSE 'paused' END,error_code=? WHERE id=? AND tenant_id=? AND revision=?",&[Bind::int(i64::from(good)),Bind::text(if good{""}else{code}),Bind::text(*id),Bind::text(&a.tenant_id),Bind::int(row["revision"].as_i64().unwrap_or(0))]).await?;
                self.audit(a, if good { "connection.tested" } else { "connection.test_failed" }, id).await?;
                Ok(output(
                    if good { 200 } else { 422 },
                    json!({"ok":good,"code":code,"detail":if good{"Authentication and read permission verified. No log cursor was advanced."}else{"Check the required permissions, credential expiry and vendor setup. Provider response bodies and secrets are not returned."}}),
                ))
            }
            ("POST", ["connections", id, "enabled"]) => {
                let Some(row) = self.connection(a, id).await? else { return Ok(Reply::not_found()) };
                let enabled = input["enabled"] == true;
                if Some(row["revision"].as_i64().unwrap_or(0)) != input["revision"].as_i64() {
                    return Ok(Reply::detail(409, "connection revision changed"));
                }
                if enabled && !matches!(row["status"].as_str(), Some("ready" | "enabled")) {
                    return Ok(Reply::detail(409, "test this credential revision before enabling collection"));
                }
                if enabled && row["provider"] == "azure-sentinel" {
                    return Ok(Reply::detail(
                        400,
                        "Azure deployment connections are used by Atlas; background collection is not enabled here",
                    ));
                }
                if enabled && row["provider"] == "microsoft-365" {
                    if input["confirm_subscription"] != true {
                        return Ok(Reply::detail(409, "confirm starting this Microsoft 365 audit subscription"));
                    }
                    let s = self.secrets(&row).await?;
                    let config: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}")).unwrap();
                    let token = self.microsoft_token(&config, &s, "https://manage.office.com/.default").await?;
                    self.http(
                        "POST",
                        &format!(
                            "https://manage.office.com/api/v1.0/{}/activity/feed/subscriptions/start?contentType={}",
                            object(&config, "tenant_id"),
                            enc(&object(&config, "content_type"))
                        ),
                        vec![("authorization".into(), format!("Bearer {token}"))],
                        json!({}),
                    )
                    .await?;
                }
                self.app.db.run("UPDATE hub_connections SET status=?,due_ms=?,lease_until=0,lease_token='' WHERE id=? AND tenant_id=? AND revision=?",&[Bind::text(if enabled{"enabled"}else{"paused"}),Bind::int(now),Bind::text(*id),Bind::text(&a.tenant_id),Bind::int(row["revision"].as_i64().unwrap_or(0))]).await?;
                self.audit(a, if enabled { "connection.enabled" } else { "connection.paused" }, id).await?;
                Ok(output(200, json!({"enabled":enabled})))
            }
            ("POST", ["connections", id, "collect"]) => {
                let Some(row) = self.connection(a, id).await? else { return Ok(Reply::not_found()) };
                if row["status"] != "enabled" {
                    return Ok(Reply::detail(409, "enable a tested connection first"));
                }
                let run = self.collect_one(&row, true).await?;
                Ok(output(200, run))
            }
            ("DELETE", ["connections", id]) => {
                if self.connection(a, id).await?.is_none() {
                    return Ok(Reply::not_found());
                }
                self.app
                    .db
                    .run("DELETE FROM hub_connections WHERE id=? AND tenant_id=?", &[Bind::text(*id), Bind::text(&a.tenant_id)])
                    .await?;
                self.audit(a, "connection.revoked", id).await?;
                Ok(output(200, json!({"revoked":true})))
            }
            _ => Ok(Reply::not_found()),
        }
    }
    pub async fn http(&self, method: &str, url: &str, mut headers: Vec<(String, String)>, body: Value) -> Result<HttpResponse, Fault> {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) {
            headers.push(("content-type".into(), "application/json".into()));
        }
        let r = self
            .services
            .request(HttpRequest {
                method: method.into(),
                url: url.into(),
                headers,
                body: if method == "GET" { String::new() } else { body.to_string() },
            })
            .await?;
        if !(200..300).contains(&r.status) {
            return Err(Fault::new(match r.status {
                401 => "provider authentication rejected",
                403 => "provider permission rejected",
                429 => "provider rate limited",
                _ => "provider request failed",
            }));
        }
        Ok(r)
    }
    pub async fn microsoft_token(&self, c: &Value, s: &Value, scope: &str) -> Result<String, Fault> {
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
            enc(&object(c, "client_id")),
            enc(&object(s, "client_secret")),
            enc(scope)
        );
        let r = self
            .services
            .request(HttpRequest {
                method: "POST".into(),
                url: format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", object(c, "tenant_id")),
                headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
                body,
            })
            .await?;
        if !(200..300).contains(&r.status) {
            return Err(Fault::new("Microsoft authentication failed"));
        }
        body_json(&r)?["access_token"].as_str().filter(|s| !s.is_empty()).map(str::to_owned).ok_or(Fault::new("Microsoft token missing"))
    }
    pub async fn page(&self, row: &Value, cursor: &Value, test: bool) -> Result<Batch, Fault> {
        let p = object(row, "provider");
        let c: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}")).map_err(|_| Fault::new("connection config invalid"))?;
        let secrets = self.secrets(row).await?;
        let mut next = cursor.clone();
        let window = cursor["window"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or(self.services.operation("date", json!({"ms":self.app.rt.now_ms()-300000.0})).await?.as_str().unwrap_or("").into());
        if next["window"].is_null() {
            next["window"] = json!(window);
        }
        let current = self.app.rt.now_iso();
        let auth = |t: String| vec![("authorization".into(), t)];
        let mut events = match p.as_str() {
            "entra-signins" | "defender" => {
                let token = self.microsoft_token(&c, &secrets, "https://graph.microsoft.com/.default").await?;
                let path = if p == "defender" { "/v1.0/security/alerts_v2" } else { "/v1.0/auditLogs/signIns" };
                let column = "createdDateTime";
                let first = format!(
                    "https://graph.microsoft.com{path}?$top={}&$filter={}",
                    if test { 1 } else { 100 },
                    enc(&format!("{column} ge {window}"))
                );
                let url = if let Some(n) = cursor["next"].as_str() { checked_next(n, "https://graph.microsoft.com", path)? } else { first };
                let body = body_json(&self.http("GET", &url, auth(format!("Bearer {token}")), Value::Null).await?)?;
                if let Some(n) = body["@odata.nextLink"].as_str() {
                    next["next"] = json!(checked_next(n, "https://graph.microsoft.com", path)?);
                } else {
                    next = json!({"window":current});
                }
                body["value"].as_array().cloned().ok_or(Fault::new("Graph events missing"))?
            }
            "azure-sentinel" => {
                let token = self.microsoft_token(&c, &secrets, "https://management.azure.com/.default").await?;
                self.http("GET",&format!("https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.OperationalInsights/workspaces/{}?api-version=2023-09-01",object(&c,"subscription_id"),object(&c,"resource_group"),object(&c,"workspace")),auth(format!("Bearer {token}")),Value::Null).await?;
                vec![]
            }
            "okta" => {
                let origin = format!("https://{}", object(&c, "domain"));
                let url = if let Some(n) = cursor["next"].as_str() {
                    checked_next(n, &origin, "/api/v1/logs")?
                } else {
                    format!("{origin}/api/v1/logs?since={}&sortOrder=ASCENDING&limit={}", enc(&window), if test { 1 } else { 100 })
                };
                let r = self.http("GET", &url, auth(format!("SSWS {}", object(&secrets, "api_token"))), Value::Null).await?;
                let link = header(&r, "link");
                if let Some(link) = link.split(',').find(|s| s.contains("rel=\"next\"")) {
                    let n = link.split('<').nth(1).and_then(|s| s.split('>').next()).ok_or(Fault::new("invalid Okta cursor"))?;
                    next["next"] = json!(checked_next(n, &origin, "/api/v1/logs")?);
                } else {
                    next = json!({"window":current});
                }
                body_json(&r)?.as_array().cloned().ok_or(Fault::new("Okta event array missing"))?
            }
            "aws-cloudtrail" => {
                if next["end"].is_null() {
                    next["end"] = json!(self.app.rt.now_ms() / 1000.0);
                }
                if next["start"].is_null() {
                    next["start"] = json!((self.app.rt.now_ms() - 300000.0) / 1000.0);
                }
                let mut body = json!({"MaxResults":if test{1}else{50},"StartTime":next["start"],"EndTime":next["end"]});
                if !cursor["next"].is_null() {
                    body["NextToken"] = cursor["next"].clone();
                }
                let url = format!("https://cloudtrail.{}.amazonaws.com/", object(&c, "region"));
                let signed=self.services.operation("aws",json!({"url":url,"region":c["region"],"access_key_id":c["access_key_id"],"secret":secrets,"body":body.to_string(),"now_ms":self.app.rt.now_ms()})).await?;
                let headers = serde_json::from_value::<Vec<(String, String)>>(signed).map_err(|_| Fault::new("AWS signing failed"))?;
                let data = body_json(&self.http("POST", &url, headers, body).await?)?;
                if data["NextToken"].is_string() {
                    next["next"] = data["NextToken"].clone();
                } else {
                    next = json!({"start":next["end"],"end":self.app.rt.now_ms()/1000.0,"window":current});
                }
                data["Events"]
                    .as_array()
                    .ok_or(Fault::new("CloudTrail events missing"))?
                    .iter()
                    .map(|v| {
                        let mut e: Value = serde_json::from_str(v["CloudTrailEvent"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                        e["id"] = v["EventId"].clone();
                        e["title"] = v["EventName"].clone();
                        e
                    })
                    .collect()
            }
            "gcp-logging" => {
                let assertion = self
                    .services
                    .operation("gcp", json!({"email":c["client_email"],"key":secrets["private_key"],"now_ms":self.app.rt.now_ms()}))
                    .await?;
                let token = self
                    .services
                    .request(HttpRequest {
                        method: "POST".into(),
                        url: "https://oauth2.googleapis.com/token".into(),
                        headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
                        body: format!(
                            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
                            enc(assertion.as_str().ok_or(Fault::new("GCP assertion failed"))?)
                        ),
                    })
                    .await?;
                if token.status != 200 {
                    return Err(Fault::new("GCP authentication failed"));
                }
                let token = body_json(&token)?["access_token"].as_str().ok_or(Fault::new("GCP token missing"))?.to_owned();
                let mut body = json!({"resourceNames":[format!("projects/{}",object(&c,"project_id"))],"filter":format!("timestamp >= \"{window}\""),"orderBy":"timestamp asc","pageSize":if test{1}else{100}});
                if cursor["next"].is_string() {
                    body["pageToken"] = cursor["next"].clone();
                }
                let data = body_json(
                    &self.http("POST", "https://logging.googleapis.com/v2/entries:list", auth(format!("Bearer {token}")), body).await?,
                )?;
                if data["nextPageToken"].is_string() {
                    next["next"] = data["nextPageToken"].clone();
                } else {
                    next = json!({"window":current});
                }
                data["entries"].as_array().cloned().unwrap_or_default()
            }
            "microsoft-365" => {
                let token = self.microsoft_token(&c, &secrets, "https://manage.office.com/.default").await?;
                let prefix = format!("/api/v1.0/{}/activity/feed/", object(&c, "tenant_id"));
                if test {
                    self.http(
                        "GET",
                        &format!("https://manage.office.com{prefix}subscriptions/list"),
                        auth(format!("Bearer {token}")),
                        Value::Null,
                    )
                    .await?;
                    return Ok(Batch { events: vec![], checkpoint: cursor.clone() });
                }
                if cursor["files"].as_array().is_none_or(Vec::is_empty) {
                    let url = if let Some(n) = cursor["listing_next"].as_str() {
                        checked_next(n, "https://manage.office.com", &prefix)?
                    } else {
                        format!(
                            "https://manage.office.com{prefix}subscriptions/content?contentType={}&startTime={}&endTime={}",
                            enc(&object(&c, "content_type")),
                            enc(&window),
                            enc(&current)
                        )
                    };
                    let r = self.http("GET", &url, auth(format!("Bearer {token}")), Value::Null).await?;
                    let files = body_json(&r)?.as_array().cloned().ok_or(Fault::new("Microsoft 365 content list missing"))?;
                    if files.len() > 100 {
                        return Err(Fault::new("Microsoft 365 content page exceeds collector budget"));
                    }
                    let urls = files
                        .iter()
                        .map(|v| checked_next(v["contentUri"].as_str().unwrap_or(""), "https://manage.office.com", &prefix))
                        .collect::<Result<Vec<_>, _>>()?;
                    next["files"] = json!(urls);
                    next["offset"] = json!(0);
                    let n = header(&r, "NextPageUri");
                    next["listing_next"] =
                        if n.is_empty() { Value::Null } else { json!(checked_next(&n, "https://manage.office.com", &prefix)?) };
                    if urls.is_empty() {
                        return Ok(Batch { events: vec![], checkpoint: if n.is_empty() { json!({"window":current}) } else { next } });
                    }
                }
                let files = next["files"].as_array().cloned().unwrap_or_default();
                let url = checked_next(files[0].as_str().unwrap_or(""), "https://manage.office.com", &prefix)?;
                let data = body_json(&self.http("GET", &url, auth(format!("Bearer {token}")), Value::Null).await?)?;
                let records = data.as_array().ok_or(Fault::new("Microsoft 365 content is not an array"))?;
                let offset = next["offset"].as_u64().unwrap_or(0) as usize;
                let events = records.iter().skip(offset).take(100).cloned().collect::<Vec<_>>();
                if offset + events.len() < records.len() {
                    next["offset"] = json!(offset + events.len());
                } else {
                    next["files"] = json!(files[1..].to_vec());
                    next["offset"] = json!(0);
                    if files.len() == 1 && next["listing_next"].is_null() {
                        next = json!({"window":current});
                    }
                }
                events
            }
            "mimecast" => {
                let url = format!("https://{}-api.mimecast.com/api/audit/get-siem-logs", object(&c, "region"));
                let mut body = json!({"data":[{"type":"MTA","compress":false,"fileFormat":"json"}]});
                if cursor["token"].is_string() {
                    body["data"][0]["token"] = cursor["token"].clone();
                }
                let signed=self.services.operation("mimecast",json!({"application_id":c["application_id"],"secrets":secrets,"now_ms":self.app.rt.now_ms(),"request_id":self.app.rt.random_uuid(),"path":"/api/audit/get-siem-logs"})).await?;
                let r = self
                    .http("POST", &url, serde_json::from_value(signed).map_err(|_| Fault::new("Mimecast signing failed"))?, body)
                    .await?;
                let records = if let Ok(v) = serde_json::from_str::<Value>(&r.body) {
                    v.as_array().cloned().ok_or_else(|| Fault::new("Mimecast returned an unexpected object, not a log stream"))?
                } else {
                    r.body
                        .lines()
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| serde_json::from_str::<Value>(s).map_err(|_| Fault::new("Mimecast SIEM stream is not JSON lines")))
                        .collect::<Result<Vec<_>, _>>()?
                };
                let offset = cursor["offset"].as_u64().unwrap_or(0) as usize;
                let out = records.iter().skip(offset).take(100).cloned().collect::<Vec<_>>();
                if offset + out.len() < records.len() {
                    next["offset"] = json!(offset + out.len());
                } else {
                    let token = header(&r, "mc-siem-token");
                    next = if token.is_empty() { cursor.clone() } else { json!({"token":token}) };
                }
                out
            }
            _ => return Err(Fault::new("this connection is not a polling provider")),
        };
        if events.len() > 100 {
            return Err(Fault::new("provider batch exceeds 100 events; cursor was not advanced"));
        }
        for e in &mut events {
            if !e.is_object() {
                return Err(Fault::new("provider returned a non-object event"));
            }
            match p.as_str() {
                "entra-signins" => {
                    e["Account"] = e["userPrincipalName"].clone();
                    e["SourceIP"] = e["ipAddress"].clone();
                    e["Title"] = json!("Microsoft Entra sign-in");
                }
                "defender" => {
                    e["alert"] = json!(true);
                }
                "okta" => {
                    e["id"] = e["uuid"].clone();
                    e["timestamp"] = e["published"].clone();
                    e["Account"] = e["actor"]["alternateId"].clone();
                    e["Title"] = e["displayMessage"].clone();
                    e["severity"] = json!(match e["severity"].as_str().unwrap_or("") {
                        "ERROR" => "high",
                        "WARN" => "medium",
                        _ => "informational",
                    });
                }
                "gcp-logging" => {
                    e["id"] = if let (Some(log), Some(id)) = (e["logName"].as_str(), e["insertId"].as_str()) {
                        json!(format!("{log}:{id}"))
                    } else {
                        Value::Null
                    };
                    e["Title"] = e["protoPayload"]["methodName"].clone();
                    e["severity"] = json!(match e["severity"].as_str().unwrap_or("") {
                        "EMERGENCY" | "ALERT" | "CRITICAL" => "critical",
                        "ERROR" => "high",
                        "WARNING" => "medium",
                        _ => "informational",
                    });
                }
                "microsoft-365" => {
                    e["id"] = e["Id"].clone();
                    e["timestamp"] = e["CreationTime"].clone();
                    e["Account"] = e["UserId"].clone();
                    e["Title"] = e["Operation"].clone();
                }
                _ => {}
            }
        }
        Ok(Batch { events, checkpoint: next })
    }
    pub async fn ingest_batch(&self, row: &Value, events: &[Value]) -> Result<usize, Fault> {
        if events.is_empty() {
            return Ok(0);
        }
        if events.len() > 100 {
            return Err(Fault::new("connector batch exceeds 100 records"));
        }
        let tenant = object(row, "tenant_id");
        let source = format!("connector:{}:{}", object(row, "provider"), object(row, "id"));
        let now = self.app.rt.now_ms() as i64;
        let mut records = vec![];
        for e in events {
            let record = crate::normalize::record(if row["provider"] == "defender" { "defender" } else { "generic" }, e, self.app.rt)
                .map_err(|_| Fault::new("provider event failed normalization; cursor retained"))?;
            let external = record.external_id.clone().unwrap_or(self.app.crypto.sha256_hex(&e.to_string()).await?);
            let id = self.app.crypto.sha256_hex(&format!("{tenant}\0{source}\0{external}")).await?;
            records.push(record.binds(&tenant, &source, &id, now));
        }
        if !crate::store::budget(self.app.db, &tenant, "ingest", now / 86400000, records.len() as i64, 10000).await? {
            return Err(Fault::new("tenant ingestion budget reached"));
        }
        self.app.db.batch(crate::store::INSERT_LOG, &records).await?;
        Ok(records.len())
    }
    pub async fn collect_one(&self, row: &Value, manual: bool) -> Result<Value, Fault> {
        let now = self.app.rt.now_ms() as i64;
        let id = object(row, "id");
        let lease = self.app.rt.random_uuid();
        let revision = row["revision"].as_i64().unwrap_or(0);
        let claimed=self.app.db.first("UPDATE hub_connections SET lease_token=?,lease_until=? WHERE id=? AND tenant_id=? AND revision=? AND status='enabled' AND lease_until<? AND (?=1 OR due_ms<=?) RETURNING id",&[Bind::text(&lease),Bind::int(now+120000),Bind::text(&id),Bind::text(object(row,"tenant_id")),Bind::int(revision),Bind::int(now),Bind::int(i64::from(manual)),Bind::int(now)]).await?;
        if claimed.is_none() {
            return Ok(json!({"status":"busy"}));
        }
        let mut code = "provider_error";
        let mut accepted = 0;
        let mut checkpoint = None;
        if !self.owner_active(row, false).await? {
            code = "owner_inactive";
        } else {
            let cursor: Value = serde_json::from_str(row["checkpoint"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
            if let Ok(batch) = self.page(row, &cursor, false).await {
                if self
                    .app
                    .db
                    .first(
                        "SELECT id FROM hub_connections WHERE id=? AND revision=? AND lease_token=? AND status='enabled'",
                        &[Bind::text(&id), Bind::int(revision), Bind::text(&lease)],
                    )
                    .await?
                    .is_some()
                {
                    match self.ingest_batch(row, &batch.events).await {
                        Ok(n) => {
                            accepted = n;
                            checkpoint = Some(batch.checkpoint);
                            code = "ok";
                        }
                        Err(_) => {
                            code = "ingestion_rejected";
                        }
                    }
                } else {
                    code = "connection_changed";
                }
            }
        }
        let success = checkpoint.is_some();
        let status = if success { "success" } else { "failed" };
        self.app.db.run("UPDATE hub_connections SET checkpoint=CASE WHEN ?=1 THEN ? ELSE checkpoint END,last_ms=?,error_code=?,due_ms=?,lease_until=0,lease_token='',status=CASE WHEN ?='owner_inactive' THEN 'paused' ELSE status END WHERE id=? AND revision=? AND lease_token=?",&[Bind::int(i64::from(success)),Bind::text(checkpoint.unwrap_or(json!({})).to_string()),Bind::int(now),Bind::text(if success{""}else{code}),Bind::int(now+if success{300000}else{900000}),Bind::text(code),Bind::text(&id),Bind::int(revision),Bind::text(&lease)]).await?;
        self.app
            .db
            .run(
                "INSERT INTO hub_runs(id,tenant_id,connection_id,status,accepted,code,created_ms) VALUES(?,?,?,?,?,?,?)",
                &[
                    Bind::text(self.app.rt.random_uuid()),
                    Bind::text(object(row, "tenant_id")),
                    Bind::text(&id),
                    Bind::text(status),
                    Bind::int(accepted as i64),
                    Bind::text(code),
                    Bind::int(now),
                ],
            )
            .await?;
        Ok(json!({"status":status,"accepted":accepted,"code":code,"checkpoint_advanced":success}))
    }
    pub async fn collect_due(&self) -> Result<(), Fault> {
        super::schema(self.app.db).await?;
        let now = self.app.rt.now_ms() as i64;
        let rows=self.app.db.all("SELECT * FROM hub_connections WHERE status='enabled' AND provider!='webhook' AND due_ms<=? AND lease_until<? ORDER BY due_ms LIMIT 10",&[Bind::int(now),Bind::int(now)]).await?;
        for row in rows {
            let _ = self.collect_one(&value(&row), false).await?;
        }
        self.app
            .db
            .run(
                "DELETE FROM hub_runs WHERE id IN (SELECT id FROM hub_runs WHERE created_ms<? LIMIT 500)",
                &[Bind::int(now - 30 * 86400000)],
            )
            .await?;
        Ok(())
    }
    pub async fn receive(&self, id: &str, token: &str, input: &Value) -> Result<Reply, Fault> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Reply::detail(401, "invalid connector credential"));
        }
        let Some(row) = self
            .app
            .db
            .first("SELECT * FROM hub_connections WHERE id=? AND provider='webhook' AND status='enabled'", &[Bind::text(id)])
            .await?
        else {
            return Ok(Reply::detail(401, "invalid connector credential"));
        };
        let row = value(&row);
        if !self.owner_active(&row, false).await? {
            return Ok(Reply::detail(401, "connection owner is inactive"));
        }
        let secrets = self.secrets(&row).await?;
        if secrets["token_hash"] != self.app.crypto.sha256_hex(token).await? {
            return Ok(Reply::detail(401, "invalid connector credential"));
        }
        let Some(events) = input["events"].as_array().filter(|e| !e.is_empty() && e.len() <= 100) else {
            return Ok(Reply::detail(400, "send 1-100 JSON events"));
        };
        let accepted = match self.ingest_batch(&row, events).await {
            Ok(n) => n,
            Err(_) => return Ok(Reply::detail(422, "events failed normalization or the tenant quota was reached")),
        };
        Ok(output(202, json!({"accepted":accepted,"delivery":"durable","duplicate_policy":"first_write_wins"})))
    }
}
