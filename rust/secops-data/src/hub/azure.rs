//! Paid Atlas deployment: canonical disabled Sentinel rules, provider validation, scope-bound
//! confirmation, idempotent submission and recorded results. No arbitrary ARM resources.
use super::connectors::uuid;
use super::*;
const API: &str = "2025-04-01";
fn string(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").into()
}
fn literal(v: Value) -> Value {
    match v {
        Value::String(s) if s.starts_with('[') => json!(format!("[{s}")),
        Value::Array(a) => Value::Array(a.into_iter().map(literal).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, v)| (k, literal(v))).collect()),
        v => v,
    }
}
pub fn canonical_template(input: &Value, workspace: &str) -> Result<Value, &'static str> {
    let templates = input["templates"].as_array().ok_or("templates must be an array of Atlas ARM files")?;
    if templates.is_empty() || templates.len() > 50 {
        return Err("choose 1-50 Atlas templates");
    }
    let mut resources = vec![];
    let mut ids = std::collections::BTreeSet::new();
    for template in templates {
        let rows = template["resources"].as_array().ok_or("template resources are missing")?;
        for r in rows {
            if r["type"] != "Microsoft.OperationalInsights/workspaces/providers/alertRules" || r["kind"] != "Scheduled" {
                return Err("Atlas deployment accepts scheduled Sentinel alert rules only");
            }
            let original = r["name"].as_str().ok_or("rule name is missing")?;
            // Atlas exports a fixed GUID in its resource name. Expressions are never executed
            // here: only that GUID is extracted, and target scope comes from the connection.
            let id = original.split('/').next_back().unwrap_or("").trim_end_matches("')]").trim_matches('\'');
            let id = if uuid(id) {
                id.to_owned()
            } else {
                original
                    .as_bytes()
                    .windows(36)
                    .filter_map(|s| std::str::from_utf8(s).ok())
                    .find(|s| uuid(s))
                    .ok_or("rule must contain a fixed UUID")?
                    .to_owned()
            };
            if !ids.insert(id.clone()) {
                return Err("duplicate rule identifiers in this deployment");
            }
            let props = &r["properties"];
            let Some(name) = field(props, "displayName", 256) else { return Err("rule display name is required") };
            let query =
                props["query"].as_str().filter(|s| !s.trim().is_empty() && s.len() <= 65536).ok_or("a bounded KQL query is required")?;
            let severity = props["severity"].as_str().unwrap_or("Medium");
            if !["Informational", "Low", "Medium", "High"].contains(&severity) {
                return Err("invalid Sentinel severity");
            }
            let mut p = json!({"displayName":name,"description":props["description"].as_str().unwrap_or("").chars().take(5000).collect::<String>(),"query":query,"severity":severity,"enabled":false,"queryFrequency":"PT5M","queryPeriod":"PT30M","triggerOperator":"GreaterThan","triggerThreshold":0,"suppressionDuration":"PT5H","suppressionEnabled":false});
            for k in ["queryFrequency", "queryPeriod", "suppressionDuration"] {
                if let Some(s) = props[k].as_str() {
                    if s.len() > 20 || !s.starts_with('P') || !s.bytes().all(|b| b.is_ascii_digit() || b"PTDHMS".contains(&b)) {
                        return Err("invalid rule duration");
                    }
                    p[k] = json!(s);
                }
            }
            for k in ["tactics", "techniques", "entityMappings", "customDetails", "eventGroupingSettings"] {
                if !props[k].is_null() {
                    if props[k].to_string().len() > 16000 {
                        return Err("rule mapping exceeds budget");
                    }
                    p[k] = props[k].clone();
                }
            }
            resources.push(json!({"type":"Microsoft.OperationalInsights/workspaces/providers/alertRules","apiVersion":"2023-12-01-preview","name":format!("{workspace}/Microsoft.SecurityInsights/{id}"),"kind":"Scheduled","properties":literal(p)}));
        }
    }
    if resources.is_empty() || resources.len() > 50 {
        return Err("deployment exceeds 50 rules");
    }
    Ok(
        json!({"$schema":"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#","contentVersion":"1.0.0.0","resources":resources}),
    )
}
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    async fn azure_connection(&self, a: &AuthContext, id: &str) -> Result<Option<Value>, Fault> {
        Ok(self.connection(a, id).await?.filter(|r| r["provider"] == "azure-sentinel"))
    }
    fn deployment_url(c: &Value, id: &str) -> String {
        format!("https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Resources/deployments/atlas-{}?api-version={API}",string(c,"subscription_id"),string(c,"resource_group"),id)
    }
    pub async fn atlas(&self, a: &AuthContext, method: &str, parts: &[&str], input: &Value) -> Result<Reply, Fault> {
        let now = self.app.rt.now_ms() as i64;
        if matches!(parts, ["atlas", "connections", ..]) {
            if method == "GET" && parts.len() == 2 {
                let rows=self.app.db.all("SELECT id,label,config,revision,status,error_code FROM hub_connections WHERE tenant_id=? AND provider='azure-sentinel' AND (owner=? OR ?=1) ORDER BY created_ms DESC LIMIT 100",&[Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::int(i64::from(admin(a)))]).await?;
                return Ok(output(200, json!({"connections":rows.iter().map(value).collect::<Vec<_>>()})));
            }
            let allowed = (method == "POST" && parts.len() == 2)
                || (parts.len() == 4 && matches!(parts[3], "test" | "rotate"))
                || (method == "DELETE" && parts.len() == 3);
            if !allowed {
                return Ok(Reply::not_found());
            }
            if parts.len() > 2 && self.azure_connection(a, parts[2]).await?.is_none() {
                return Ok(Reply::not_found());
            }
            let mut v = input.clone();
            if parts.len() == 2 {
                v["provider"] = json!("azure-sentinel");
            }
            let mut route = vec!["connections"];
            route.extend_from_slice(&parts[2..]);
            return self.connections(a, method, &route, &v).await;
        }
        match (method, parts) {
            ("GET", ["atlas", "deployments"]) => {
                let rows=self.app.db.all("SELECT id,connection_id,digest,state,created_ms,updated_ms FROM hub_deployments WHERE tenant_id=? AND actor=? ORDER BY created_ms DESC LIMIT 100",&[Bind::text(&a.tenant_id),Bind::text(&a.subject)]).await?;
                Ok(output(200, json!({"deployments":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["atlas", "prepare"]) => {
                let Some(cid) = field(input, "connection_id", 80) else { return Ok(Reply::detail(400, "choose an Azure connection")) };
                let Some(row) = self.azure_connection(a, cid).await? else { return Ok(Reply::not_found()) };
                if !matches!(row["status"].as_str(), Some("ready" | "enabled")) {
                    return Ok(Reply::detail(409, "test this Azure connection first"));
                }
                if !self.owner_active(&row, true).await? {
                    return Ok(Reply::detail(403, "connection owner no longer has Atlas deployment access"));
                }
                let config: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                let template = match canonical_template(input, config["workspace"].as_str().unwrap_or("")) {
                    Ok(v) => v,
                    Err(e) => return Ok(Reply::detail(400, e)),
                };
                let payload = json!({"properties":{"mode":"Incremental","template":template}});
                let digest=self.app.crypto.sha256_hex(&json!({"payload":payload,"connection_id":cid,"connection_revision":row["revision"],"subscription":config["subscription_id"],"resource_group":config["resource_group"]}).to_string()).await?;
                let Some(key) = field(input, "request_key", 80) else {
                    return Ok(Reply::detail(400, "request_key is required for idempotency"));
                };
                let id = self.app.rt.random_uuid();
                self.app.db.run("INSERT OR IGNORE INTO hub_deployments(id,tenant_id,actor,connection_id,connection_revision,digest,payload,state,expires_ms,created_ms,updated_ms,request_key) VALUES(?,?,?,?,?,?,?,'prepared',?,?,?,?)",&[Bind::text(&id),Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::text(cid),Bind::int(row["revision"].as_i64().unwrap_or(0)),Bind::text(&digest),Bind::text(payload.to_string()),Bind::int(now+900000),Bind::int(now),Bind::int(now),Bind::text(key)]).await?;
                let record = self
                    .app
                    .db
                    .first(
                        "SELECT id,digest,state FROM hub_deployments WHERE tenant_id=? AND actor=? AND request_key=?",
                        &[Bind::text(&a.tenant_id), Bind::text(&a.subject), Bind::text(key)],
                    )
                    .await?
                    .unwrap();
                let v = value(&record);
                if v["digest"] != digest {
                    return Ok(Reply::detail(409, "request_key already refers to different rules or scope"));
                }
                self.audit(a, "atlas.prepared", v["id"].as_str().unwrap_or("")).await?;
                Ok(output(
                    201,
                    json!({"deployment":v,"target":{"subscription_id":config["subscription_id"],"resource_group":config["resource_group"],"workspace":config["workspace"]},"template":payload["properties"]["template"],"rules_disabled":true,"expires_ms":now+900000}),
                ))
            }
            ("POST", ["atlas", "deployments", id, "validate"])
            | ("POST", ["atlas", "deployments", id, "confirm"])
            | ("GET", ["atlas", "deployments", id]) => {
                let Some(record) = self
                    .app
                    .db
                    .first(
                        "SELECT * FROM hub_deployments WHERE id=? AND tenant_id=? AND actor=?",
                        &[Bind::text(*id), Bind::text(&a.tenant_id), Bind::text(&a.subject)],
                    )
                    .await?
                else {
                    return Ok(Reply::not_found());
                };
                let record = value(&record);
                let Some(connection) = self.azure_connection(a, record["connection_id"].as_str().unwrap_or("")).await? else {
                    return Ok(Reply::detail(409, "Azure connection was removed"));
                };
                if !self.owner_active(&connection, true).await? || record["connection_revision"] != connection["revision"] {
                    return Ok(Reply::detail(409, "Azure connection or entitlement changed; prepare again"));
                }
                if method == "POST" && !matches!(connection["status"].as_str(), Some("ready" | "enabled")) {
                    return Ok(Reply::detail(409, "Azure connection is disabled; test it before preparing again"));
                }
                let config: Value = serde_json::from_str(connection["config"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                let secrets = self.secrets(&connection).await?;
                let token = self.microsoft_token(&config, &secrets, "https://management.azure.com/.default").await?;
                let headers = vec![("authorization".into(), format!("Bearer {token}"))];
                let url = Self::deployment_url(&config, id);
                if method == "GET" {
                    if !matches!(record["state"].as_str(), Some("submitting" | "submitted" | "succeeded" | "failed")) {
                        return Ok(output(
                            200,
                            json!({"id":id,"state":record["state"],"digest":record["digest"],"changes":serde_json::from_str::<Value>(record["changes"].as_str().unwrap_or("{}")).unwrap_or(json!({}))}),
                        ));
                    }
                    let r = self.http("GET", &url, headers, Value::Null).await?;
                    let provider: Value = serde_json::from_str(&r.body).map_err(|_| Fault::new("Azure deployment status invalid"))?;
                    let state = match provider["properties"]["provisioningState"].as_str().unwrap_or("") {
                        "Succeeded" => "succeeded",
                        "Failed" | "Canceled" => "failed",
                        _ => "submitted",
                    };
                    self.app
                        .db
                        .run(
                            "UPDATE hub_deployments SET state=?,updated_ms=? WHERE id=? AND tenant_id=?",
                            &[Bind::text(state), Bind::int(now), Bind::text(*id), Bind::text(&a.tenant_id)],
                        )
                        .await?;
                    return Ok(output(
                        200,
                        json!({"id":id,"state":state,"digest":record["digest"],"azure_state":provider["properties"]["provisioningState"],"rules_disabled":true}),
                    ));
                }
                let action = parts[3];
                if record["expires_ms"].as_i64().unwrap_or(0) < now {
                    return Ok(Reply::detail(409, "deployment confirmation expired; prepare again"));
                }
                if action == "validate" {
                    if !matches!(record["state"].as_str(), Some("prepared" | "validating" | "validated")) {
                        return Ok(Reply::detail(409, "deployment is already submitting or complete"));
                    }
                    let payload: Value = serde_json::from_str(record["payload"].as_str().unwrap_or("{}")).unwrap();
                    let mut progress: Value = serde_json::from_str(record["changes"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                    let sub = config["subscription_id"].as_str().unwrap_or("");
                    let allowed = format!("https://management.azure.com/subscriptions/{sub}/");
                    for (phase, suffix) in [("validation", "validate"), ("what_if", "whatIf")] {
                        if progress[format!("{phase}_done")] == true {
                            continue;
                        }
                        let key = format!("{phase}_url");
                        let polling = progress[&key].as_str();
                        let target = if let Some(operation) = polling {
                            super::connectors::checked_next(operation, "https://management.azure.com", &format!("/subscriptions/{sub}/"))?
                        } else {
                            url.replace(&format!("?api-version={API}"), &format!("/{suffix}?api-version={API}"))
                        };
                        if !target.starts_with(&allowed) {
                            return Ok(Reply::detail(422, "Azure returned an operation outside the chosen subscription"));
                        }
                        let response = match self
                            .http(
                                if polling.is_some() { "GET" } else { "POST" },
                                &target,
                                headers.clone(),
                                if polling.is_some() { Value::Null } else { payload.clone() },
                            )
                            .await
                        {
                            Ok(r) => r,
                            Err(_) => return Ok(Reply::detail(422, "Azure rejected validation, what-if or the chosen target permissions")),
                        };
                        let result: Value = match serde_json::from_str(if response.status == 202 && response.body.trim().is_empty() {
                            "{}"
                        } else {
                            &response.body
                        }) {
                            Ok(v @ Value::Object(_)) => v,
                            _ => return Ok(Reply::detail(422, "Azure returned an invalid validation response")),
                        };
                        let state = result["status"].as_str().unwrap_or("");
                        if !result["error"].is_null() || matches!(state, "Failed" | "Canceled") {
                            return Ok(Reply::detail(422, "Azure validation or what-if failed"));
                        }
                        if response.status == 202 || (polling.is_some() && state != "Succeeded") {
                            if polling.is_none() {
                                let operation = response
                                    .headers
                                    .iter()
                                    .find(|(h, _)| h.eq_ignore_ascii_case("azure-asyncoperation"))
                                    .or_else(|| response.headers.iter().find(|(h, _)| h.eq_ignore_ascii_case("location")))
                                    .map(|(_, v)| v.as_str())
                                    .unwrap_or("");
                                let checked = super::connectors::checked_next(
                                    operation,
                                    "https://management.azure.com",
                                    &format!("/subscriptions/{sub}/"),
                                )?;
                                progress[&key] = json!(checked);
                            }
                            self.app.db.run("UPDATE hub_deployments SET state='validating',changes=?,updated_ms=? WHERE id=? AND tenant_id=? AND state IN ('prepared','validating','validated')",&[Bind::text(progress.to_string()),Bind::int(now),Bind::text(*id),Bind::text(&a.tenant_id)]).await?;
                            return Ok(output(202, json!({"id":id,"state":"validating","phase":phase,"retry_after_seconds":5})));
                        }
                        if phase == "what_if" {
                            let changes = result["properties"]["changes"].as_array().or_else(|| result["changes"].as_array());
                            let Some(changes) = changes else {
                                return Ok(Reply::detail(422, "Azure what-if did not return a completed change set"));
                            };
                            if changes.iter().any(|c| c["changeType"] == "Delete") {
                                return Ok(Reply::detail(422, "unexpected resource deletion in what-if; deployment was not authorized"));
                            }
                            progress["changes"] = json!(changes
                                .iter()
                                .take(100)
                                .map(|c| json!({"resource_id":c["resourceId"],"change_type":c["changeType"]}))
                                .collect::<Vec<_>>());
                        }
                        progress[format!("{phase}_done")] = json!(true);
                    }
                    let preview = json!({"validated":true,"resource_count":payload["properties"]["template"]["resources"].as_array().map_or(0,Vec::len),"mode":"Incremental","rules_enabled":false,"changes":progress["changes"]});
                    self.app.db.run("UPDATE hub_deployments SET state='validated',changes=?,updated_ms=? WHERE id=? AND tenant_id=? AND state IN ('prepared','validating','validated')",&[Bind::text(preview.to_string()),Bind::int(now),Bind::text(*id),Bind::text(&a.tenant_id)]).await?;
                    self.audit(a, "atlas.validated", id).await?;
                    return Ok(output(200, json!({"id":id,"state":"validated","digest":record["digest"],"preview":preview})));
                }
                if input["digest"] != record["digest"] || input["confirm"] != true {
                    return Ok(Reply::detail(409, "confirm the exact validated template digest and target"));
                }
                // Only one caller can consume the validation. A network uncertainty leaves the
                // deterministic Azure deployment name available for read-only reconciliation.
                let changed=self.app.db.first("UPDATE hub_deployments SET state='submitting',updated_ms=? WHERE id=? AND tenant_id=? AND actor=? AND state='validated' AND expires_ms>=? AND EXISTS(SELECT 1 FROM hub_connections c WHERE c.id=hub_deployments.connection_id AND c.revision=hub_deployments.connection_revision AND c.status IN ('ready','enabled')) RETURNING id",&[Bind::int(now),Bind::text(*id),Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::int(now)]).await?;
                if changed.is_none() {
                    return Ok(Reply::detail(409, "confirmation was already consumed or validation is missing"));
                }
                let payload: Value = serde_json::from_str(record["payload"].as_str().unwrap_or("{}")).unwrap();
                match self.http("PUT", &url, headers, payload).await {
                    Ok(_) => {
                        self.app
                            .db
                            .run(
                                "UPDATE hub_deployments SET state='submitted',updated_ms=? WHERE id=? AND tenant_id=?",
                                &[Bind::int(now), Bind::text(*id), Bind::text(&a.tenant_id)],
                            )
                            .await?;
                        self.audit(a, "atlas.submitted", id).await?;
                        Ok(output(202, json!({"id":id,"state":"submitted","rules_disabled":true})))
                    }
                    Err(_) => Ok(output(
                        202,
                        json!({"id":id,"state":"submitting","detail":"Submission could not be confirmed. Check status before attempting another deployment."}),
                    )),
                }
            }
            _ => Ok(Reply::not_found()),
        }
    }
}
