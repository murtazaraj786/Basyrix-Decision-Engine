use basyrix_http::{Bind, Db, Fault, Object};
use serde_json::Value;

pub async fn schema<D: Db>(db: &D) -> Result<(), Fault> {
    for sql in [
        "CREATE TABLE IF NOT EXISTS acc_blueprints(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,name TEXT NOT NULL,created_by TEXT NOT NULL,created_ms INTEGER NOT NULL,published_n INTEGER)",
        "CREATE INDEX IF NOT EXISTS acc_blueprints_tenant ON acc_blueprints(tenant_id,created_ms DESC)",
        "CREATE TABLE IF NOT EXISTS acc_versions(blueprint_id TEXT NOT NULL,tenant_id TEXT NOT NULL,n INTEGER NOT NULL,status TEXT NOT NULL,doc TEXT NOT NULL,editors TEXT NOT NULL,submitted_by TEXT,approved_by TEXT,note TEXT,created_ms INTEGER NOT NULL,updated_ms INTEGER NOT NULL,PRIMARY KEY(blueprint_id,n))",
        "CREATE TABLE IF NOT EXISTS acc_audit(tenant_id TEXT NOT NULL,seq INTEGER NOT NULL,at_ms INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,detail TEXT NOT NULL,prev TEXT NOT NULL,hash TEXT NOT NULL,PRIMARY KEY(tenant_id,seq))",
        "CREATE TABLE IF NOT EXISTS acc_reviews(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,blueprint_id TEXT NOT NULL,version_n INTEGER NOT NULL,customer_id TEXT,reviewer TEXT NOT NULL,due_ms INTEGER NOT NULL,status TEXT NOT NULL,created_by TEXT NOT NULL,created_ms INTEGER NOT NULL,closed_ms INTEGER)",
        "CREATE TABLE IF NOT EXISTS acc_review_items(id TEXT PRIMARY KEY,review_id TEXT NOT NULL,tenant_id TEXT NOT NULL,subject TEXT NOT NULL,label TEXT NOT NULL,decision TEXT,note TEXT,decided_by TEXT,decided_ms INTEGER)",
        "CREATE INDEX IF NOT EXISTS acc_review_items_review ON acc_review_items(review_id)",
        "CREATE TABLE IF NOT EXISTS acc_requests(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,blueprint_id TEXT NOT NULL,persona_id TEXT NOT NULL,customer_id TEXT NOT NULL,staff_ref TEXT NOT NULL,country TEXT NOT NULL,assurances TEXT NOT NULL,justification TEXT NOT NULL,ticket TEXT,hours INTEGER NOT NULL,status TEXT NOT NULL,requested_by TEXT NOT NULL,decided_by TEXT,requested_ms INTEGER NOT NULL,decided_ms INTEGER,expires_ms INTEGER)",
        "CREATE INDEX IF NOT EXISTS acc_requests_tenant ON acc_requests(tenant_id,requested_ms DESC)",
        "CREATE TABLE IF NOT EXISTS acc_posture(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,taken_ms INTEGER NOT NULL,score INTEGER NOT NULL,findings TEXT NOT NULL,taken_by TEXT NOT NULL,source TEXT NOT NULL DEFAULT '',warnings TEXT NOT NULL DEFAULT '[]',customer_id TEXT NOT NULL DEFAULT '')",
        "CREATE TABLE IF NOT EXISTS acc_connections(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,kind TEXT NOT NULL,name TEXT NOT NULL,config TEXT NOT NULL,created_by TEXT NOT NULL,created_ms INTEGER NOT NULL,last_run_ms INTEGER,last_status TEXT,last_detail TEXT)",
        "CREATE INDEX IF NOT EXISTS acc_connections_tenant ON acc_connections(tenant_id,created_ms)",
        "CREATE INDEX IF NOT EXISTS acc_posture_tenant ON acc_posture(tenant_id,customer_id,taken_ms DESC)",
        "CREATE TABLE IF NOT EXISTS acc_delegated(connection_id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,sealed TEXT NOT NULL,signed_in_by TEXT NOT NULL,updated_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS acc_key_events(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,key_name TEXT NOT NULL,action TEXT NOT NULL,by TEXT NOT NULL,at_ms INTEGER NOT NULL,detail TEXT NOT NULL DEFAULT '')",
        "CREATE INDEX IF NOT EXISTS acc_key_events_key ON acc_key_events(tenant_id,key_name,at_ms DESC)",
        "CREATE TABLE IF NOT EXISTS acc_oauth_state(state TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,connection_id TEXT NOT NULL,actor TEXT NOT NULL,verifier TEXT NOT NULL,expires_ms INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS acc_schedules(tenant_id TEXT PRIMARY KEY,enabled INTEGER NOT NULL DEFAULT 0,deliver_secret TEXT NOT NULL DEFAULT '',min_severity TEXT NOT NULL DEFAULT 'low',updated_by TEXT NOT NULL DEFAULT '',updated_ms INTEGER NOT NULL DEFAULT 0,last_run_ms INTEGER,last_status TEXT,last_detail TEXT)",
    ] {
        db.run(sql, &[]).await?;
    }
    Ok(())
}
pub fn s(row: &Object, col: &str) -> String {
    row.get(col).and_then(|r| r.decode_string()).unwrap_or_default()
}
pub fn n(row: &Object, col: &str) -> i64 {
    row.get(col).map_or(0, |r| r.as_str().parse::<f64>().unwrap_or(0.0) as i64)
}
pub fn val(row: &Object) -> Value {
    serde_json::from_str(&row.to_json()).unwrap_or(Value::Null)
}
pub fn t(x: &str) -> Bind {
    Bind::text(x)
}
pub fn i(x: i64) -> Bind {
    Bind::int(x)
}
