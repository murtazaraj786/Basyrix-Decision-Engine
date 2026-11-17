//! Bounded scheduled event detections. One durable alert per rule revision and aligned window.
use super::*;
use crate::kql;
fn checked(input: &Value, tenant: &str, now: i64) -> Result<(String, String, i64, i64, i64, String), String> {
    let name = field(input, "name", 120).ok_or("give the detection a name")?.to_owned();
    let query = input["query"].as_str().filter(|q| !q.is_empty() && q.len() <= 8192).ok_or("use a query of at most 8 KiB")?.to_owned();
    let frequency = input["frequency_ms"].as_i64().unwrap_or(300000);
    let lookback = input["lookback_ms"].as_i64().unwrap_or(3600000);
    let threshold = input["threshold"].as_i64().unwrap_or(1);
    if ![300000, 900000, 3600000].contains(&frequency) || lookback < frequency || lookback > 604800000 || !(1..=1000).contains(&threshold) {
        return Err("choose a 5m/15m/1h frequency, a lookback between frequency and seven days, and a row threshold of 1-1000".into());
    }
    let compiled = kql::compile_detection(&query, tenant, now, now - lookback, now)?;
    if !compiled.columns.iter().any(|c| c == "EventId") || threshold > compiled.limit as i64 {
        return Err("return individual events with EventId and a take limit at least as large as the threshold; aggregates cannot be scheduled here".into());
    }
    let severity = input["severity"].as_str().unwrap_or("medium");
    if !["low", "medium", "high", "critical"].contains(&severity) {
        return Err("choose a valid severity".into());
    }
    Ok((name, query, frequency, lookback, threshold, severity.into()))
}
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    async fn detection(&self, a: &AuthContext, id: &str) -> Result<Option<Value>, Fault> {
        Ok(self
            .app
            .db
            .first(
                "SELECT * FROM hub_detections WHERE id=? AND tenant_id=? AND (owner=? OR ?=1)",
                &[Bind::text(id), Bind::text(&a.tenant_id), Bind::text(&a.subject), Bind::int(i64::from(admin(a)))],
            )
            .await?
            .map(|r| value(&r)))
    }
    async fn detection_matches(&self, row: &Value, end: i64) -> Result<Vec<Value>, Fault> {
        let now = self.app.rt.now_ms() as i64;
        let compiled = kql::compile_detection(
            row["query"].as_str().unwrap_or(""),
            row["tenant_id"].as_str().unwrap_or(""),
            now,
            (end - row["lookback_ms"].as_i64().unwrap_or(3600000)).max(now - 604800000),
            end,
        )
        .map_err(|_| Fault::new("scheduled query is no longer valid"))?;
        let rows = self.app.db.all(&format!("SELECT EventId FROM ({})", compiled.sql), &compiled.binds).await?;
        Ok(rows.iter().take(compiled.limit).map(value).collect())
    }
    pub async fn detections(&self, a: &AuthContext, method: &str, parts: &[&str], input: &Value) -> Result<Reply, Fault> {
        let now = self.app.rt.now_ms() as i64;
        match (method, parts) {
            ("GET", ["detections"]) => {
                let rows=self.app.db.all("SELECT id,name,query,frequency_ms,lookback_ms,threshold,severity,status,tested,revision,last_window,last_code,due_ms FROM hub_detections WHERE tenant_id=? AND (owner=? OR ?=1) ORDER BY created_ms DESC LIMIT 100",&[Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::int(i64::from(admin(a)))]).await?;
                Ok(output(200, json!({"detections":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["detections"]) => {
                let (name, query, frequency, lookback, threshold, severity) = match checked(input, &a.tenant_id, now) {
                    Ok(v) => v,
                    Err(e) => return Ok(Reply::detail(400, &e)),
                };
                let count = self
                    .app
                    .db
                    .first("SELECT count(*) AS n FROM hub_detections WHERE tenant_id=?", &[Bind::text(&a.tenant_id)])
                    .await?
                    .unwrap();
                if value(&count)["n"].as_i64().unwrap_or(100) >= 100 {
                    return Ok(Reply::detail(429, "pilot limit of 100 detections per tenant reached"));
                }
                let id = self.app.rt.random_uuid();
                self.app.db.run("INSERT INTO hub_detections(id,tenant_id,owner,name,query,frequency_ms,lookback_ms,threshold,severity,created_ms,due_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?)",&[Bind::text(&id),Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::text(name),Bind::text(query),Bind::int(frequency),Bind::int(lookback),Bind::int(threshold),Bind::text(severity),Bind::int(now),Bind::int(now)]).await?;
                self.audit(a, "detection.created", &id).await?;
                Ok(output(201, json!({"id":id,"revision":1,"status":"paused"})))
            }
            ("POST", ["detections", id, "test"]) => {
                let Some(row) = self.detection(a, id).await? else { return Ok(Reply::not_found()) };
                if !crate::store::budget(self.app.db, &a.tenant_id, "detection-test", now / 60000, 1, 30).await? {
                    return Ok(Reply::detail(429, "detection preview limit reached"));
                }
                let matches = self.detection_matches(&row, now).await?;
                self.app
                    .db
                    .run(
                        "UPDATE hub_detections SET tested=1 WHERE id=? AND tenant_id=? AND revision=?",
                        &[Bind::text(*id), Bind::text(&a.tenant_id), Bind::int(row["revision"].as_i64().unwrap_or(0))],
                    )
                    .await?;
                self.audit(a, "detection.tested", id).await?;
                Ok(output(
                    200,
                    json!({"matches":matches.len(),"would_alert":matches.len() as i64>=row["threshold"].as_i64().unwrap_or(1),"event_ids":matches.iter().take(20).map(|r|r["EventId"].clone()).collect::<Vec<_>>(),"alert_created":false}),
                ))
            }
            ("POST", ["detections", id, "enabled"]) => {
                let Some(row) = self.detection(a, id).await? else { return Ok(Reply::not_found()) };
                let enabled = input["enabled"] == true;
                if input["revision"] != row["revision"] || (enabled && row["tested"] != 1) {
                    return Ok(Reply::detail(409, "test this detection and reload its current revision before enabling"));
                }
                let changed=self.app.db.first("UPDATE hub_detections SET status=?,revision=revision+1,due_ms=?,lease_until=0,lease_token='' WHERE id=? AND tenant_id=? AND revision=? RETURNING revision",&[Bind::text(if enabled{"enabled"}else{"paused"}),Bind::int(now),Bind::text(*id),Bind::text(&a.tenant_id),Bind::int(row["revision"].as_i64().unwrap_or(0))]).await?;
                if changed.is_none() {
                    return Ok(Reply::detail(409, "detection changed; reload it"));
                }
                self.audit(a, if enabled { "detection.enabled" } else { "detection.paused" }, id).await?;
                Ok(output(200, json!({"status":if enabled{"enabled"}else{"paused"},"revision":value(&changed.unwrap())["revision"]})))
            }
            ("DELETE", ["detections", id]) => {
                if self.detection(a, id).await?.is_none() {
                    return Ok(Reply::not_found());
                }
                self.app
                    .db
                    .run("DELETE FROM hub_detections WHERE id=? AND tenant_id=?", &[Bind::text(*id), Bind::text(&a.tenant_id)])
                    .await?;
                self.audit(a, "detection.deleted", id).await?;
                Ok(output(200, json!({"removed":true})))
            }
            _ => Ok(Reply::not_found()),
        }
    }
    pub async fn detect_due(&self) -> Result<(), Fault> {
        schema(self.app.db).await?;
        let now = self.app.rt.now_ms() as i64;
        let rules = self
            .app
            .db
            .all(
                "SELECT * FROM hub_detections WHERE status='enabled' AND due_ms<=? AND lease_until<? ORDER BY due_ms LIMIT 10",
                &[Bind::int(now), Bind::int(now)],
            )
            .await?;
        for rule in rules {
            let row = value(&rule);
            let id = row["id"].as_str().unwrap_or("");
            let tenant = row["tenant_id"].as_str().unwrap_or("");
            let revision = row["revision"].as_i64().unwrap_or(0);
            let frequency = row["frequency_ms"].as_i64().unwrap_or(300000);
            let end = now / frequency * frequency;
            let lease = self.app.rt.random_uuid();
            if self.app.db.first("UPDATE hub_detections SET lease_token=?,lease_until=? WHERE id=? AND revision=? AND status='enabled' AND lease_until<? RETURNING id",&[Bind::text(&lease),Bind::int(now+120000),Bind::text(id),Bind::int(revision),Bind::int(now)]).await?.is_none(){continue;}
            let mut code = "query_failed";
            let mut success = false;
            if !self.owner_active(&row, false).await? {
                code = "owner_inactive";
            } else if row["last_window"].as_i64().unwrap_or(0) >= end {
                code = "already_evaluated";
                success = true;
            } else if let Ok(matches) = self.detection_matches(&row, end).await {
                if self
                    .app
                    .db
                    .first(
                        "SELECT id FROM hub_detections WHERE id=? AND revision=? AND lease_token=? AND status='enabled'",
                        &[Bind::text(id), Bind::int(revision), Bind::text(&lease)],
                    )
                    .await?
                    .is_some()
                {
                    code = "no_match";
                    success = true;
                    if matches.len() as i64 >= row["threshold"].as_i64().unwrap_or(1) {
                        let stamp = self.services.operation("date", json!({"ms":end})).await?;
                        let event = json!({"id":format!("{id}:{revision}:{end}"),"timestamp":stamp,"title":row["name"],"severity":row["severity"],"alert":true,"record_type":"scheduled-detection","message":format!("Scheduled detection matched {} event rows",matches.len()),"detection_id":id,"detection_revision":revision,"window_end_ms":end,"match_event_ids":matches.iter().take(20).map(|r|r["EventId"].clone()).collect::<Vec<_>>()});
                        let source = json!({"provider":"scheduled-detection","id":id,"tenant_id":tenant});
                        success = self.ingest_batch(&source, &[event]).await.is_ok();
                        code = if success { "alert_queued" } else { "ingestion_rejected" };
                    }
                }
            }
            self.app.db.run("UPDATE hub_detections SET last_window=CASE WHEN ?=1 THEN ? ELSE last_window END,last_code=?,due_ms=?,lease_until=0,lease_token='',status=CASE WHEN ?='owner_inactive' THEN 'paused' ELSE status END WHERE id=? AND revision=? AND lease_token=?",&[Bind::int(i64::from(success)),Bind::int(end),Bind::text(code),Bind::int(if success{end+frequency}else{now+300000}),Bind::text(code),Bind::text(id),Bind::int(revision),Bind::text(&lease)]).await?;
        }
        Ok(())
    }
}
