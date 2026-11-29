//! Atomic quotas, bounded retention and a durable alert-to-situation outbox.
use basyrix_http::{Bind, Db, Fault};
use serde_json::{json, Value};

// Either Worker can receive the first event on an empty SecOps database.
static LOG_SCHEMA: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let columns: Vec<&str> = serde_json::from_str(include_str!("../../../services/secops-portal/src/siem-log-columns.json"))
        .expect("checked-in SIEM column definitions");
    format!("CREATE TABLE IF NOT EXISTS siem_logs({})", columns.join(","))
});

pub const INSERT_LOG: &str = "INSERT OR IGNORE INTO siem_logs(id,tenant_id,source,time_ms,record_type,computer,account,source_ip,destination_ip,title,severity,message,data_json,ingested_ms,alert) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
pub async fn schema<D: Db>(db: &D) -> Result<(), Fault> {
    for sql in [
        LOG_SCHEMA.as_str(),
        "CREATE INDEX IF NOT EXISTS siem_logs_tenant_time ON siem_logs(tenant_id,time_ms DESC)",
        "CREATE INDEX IF NOT EXISTS siem_logs_tenant_source ON siem_logs(tenant_id,source,time_ms DESC)",
        "CREATE INDEX IF NOT EXISTS siem_logs_host_time ON siem_logs(tenant_id,computer COLLATE NOCASE,time_ms DESC)",
        "CREATE INDEX IF NOT EXISTS siem_logs_outbox ON siem_logs(alert,delivered_ms,next_attempt_ms) WHERE alert=1 AND delivered_ms IS NULL",
        "CREATE TABLE IF NOT EXISTS siem_budget(tenant_id TEXT NOT NULL,kind TEXT NOT NULL,window INTEGER NOT NULL,used INTEGER NOT NULL,PRIMARY KEY(tenant_id,kind,window))",
        "CREATE TABLE IF NOT EXISTS siem_saved(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,name TEXT NOT NULL,query TEXT NOT NULL,created_by TEXT NOT NULL,created_ms INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS siem_saved_tenant ON siem_saved(tenant_id,created_ms DESC)",
        "CREATE TABLE IF NOT EXISTS siem_audit(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,at_ms INTEGER NOT NULL,detail TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS siem_audit_tenant ON siem_audit(tenant_id,at_ms DESC)",
    ] {
        db.run(sql,&[]).await?;
    }
    Ok(())
}
pub async fn budget<D: Db>(db: &D, tenant: &str, kind: &str, window: i64, amount: i64, maximum: i64) -> Result<bool, Fault> {
    if amount < 1 || amount > maximum {
        return Ok(false);
    }
    Ok(db.first("INSERT INTO siem_budget(tenant_id,kind,window,used) VALUES(?,?,?,?) ON CONFLICT(tenant_id,kind,window) DO UPDATE SET used=siem_budget.used+excluded.used WHERE siem_budget.used+excluded.used<=? RETURNING used",
        &[Bind::text(tenant),Bind::text(kind),Bind::int(window),Bind::int(amount),Bind::int(maximum)]).await?.is_some())
}
#[allow(async_fn_in_trait)]
pub trait Portal {
    async fn alert(&self, event: &Value) -> Result<Value, String>;
}
fn get(row: &Value, key: &str) -> String {
    row[key].as_str().unwrap_or_default().to_owned()
}
pub async fn maintenance<D: Db, P: Portal>(db: &D, portal: &P, now: i64) -> Result<(), Fault> {
    schema(db).await?;
    // Pending alerts survive retention until delivery, even if all connectors are offline.
    db.run("DELETE FROM siem_logs WHERE id IN (SELECT id FROM siem_logs WHERE ingested_ms<? AND (alert=0 OR delivered_ms IS NOT NULL) LIMIT 1000)",
        &[Bind::int(now-30*86_400_000)]).await?;
    db.run("DELETE FROM siem_audit WHERE id IN (SELECT id FROM siem_audit WHERE at_ms<? LIMIT 1000)", &[Bind::int(now - 90 * 86_400_000)])
        .await?;
    db.run(
        "DELETE FROM siem_budget WHERE (kind='query' AND window<?) OR (kind!='query' AND window<?)",
        &[Bind::int(now / 60_000 - 1440), Bind::int(now / 86_400_000 - 2)],
    )
    .await?;
    let rows = db.all("UPDATE siem_logs SET next_attempt_ms=?,attempts=attempts+1 WHERE id IN (SELECT id FROM siem_logs WHERE alert=1 AND delivered_ms IS NULL AND (next_attempt_ms IS NULL OR next_attempt_ms<=?) ORDER BY ingested_ms LIMIT 20) RETURNING *,strftime('%Y-%m-%dT%H:%M:%fZ',time_ms/1000.0,'unixepoch') AS generated_iso",
        &[Bind::int(now+60_000),Bind::int(now)]).await?;
    for row in rows {
        let row = crate::value(&row);
        let id = get(&row, "id");
        // Tenant and customer are derived from the authenticated ingestion identity, never payload.
        let event = json!({
            "event_id":format!("siem-{id}"),"tenant_id":row["tenant_id"],"customer_id":row["tenant_id"],
            "timestamp":get(&row,"generated_iso"),"category":"threat","title":if get(&row,"title").is_empty() {"External security alert".to_owned()} else {get(&row,"title")},
            "severity":if get(&row,"severity")=="informational" {"low".to_owned()} else {get(&row,"severity")},
            "confidence":0.5,"source_systems":[get(&row,"source")],"status":"active",
            "summary":get(&row,"message"),"linked_records":{"siem_event_id":id,"Computer":row["computer"],
                "Account":row["account"],"SourceIP":row["source_ip"],"DestinationIP":row["destination_ip"]}
        });
        match portal.alert(&event).await {
            Ok(response) => {
                db.run(
                    "UPDATE siem_logs SET delivered_ms=?,situation_id=? WHERE id=?",
                    &[Bind::int(now), Bind::text(response["situation_id"].as_str().unwrap_or("")), Bind::text(&id)],
                )
                .await?;
            }
            Err(_) => {
                let attempts = row["attempts"].as_u64().unwrap_or(1).min(10) as u32;
                db.run(
                    "UPDATE siem_logs SET next_attempt_ms=? WHERE id=?",
                    &[Bind::int(now + 60_000 * 2_i64.pow(attempts)), Bind::text(&id)],
                )
                .await?;
            }
        }
    }
    Ok(())
}
