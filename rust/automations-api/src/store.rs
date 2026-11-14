//! Persistence for the Hyper-Automation designer: named, saved workflow definitions and a
//! history of runs against each. A port of `services/automations-api/src/store.ts`.
//!
//! The service does not compile or execute Fabric DSL. The `workflow` a caller saves is stored
//! as the JSON text JavaScript would write for it and returned the same way; nothing here looks
//! inside it.
//!
//! Same tables, same statements and same schema marker as the TypeScript store, so the two can
//! run against one database: `tests/store.rs` pins the statements and the fingerprint to what
//! the TypeScript produces.

use std::cell::Cell;

use basyrix_http::migrate::{needs_migration, record_version, schema_fingerprint};
use basyrix_http::{Bind, Db, Fault, Field, Object, Raw, Runtime};

/// Byte-identical to `SCHEMA` in store.ts, including the line breaks inside each statement.
pub const SCHEMA: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS saved_workflows (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', name TEXT NOT NULL, trigger_event TEXT NOT NULL,\n    workflow TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS workflow_runs (\n    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', workflow_id TEXT NOT NULL, ts TEXT NOT NULL,\n    halted INTEGER NOT NULL, summary TEXT NOT NULL)",
];

/// Byte-identical to `GUARDED` in store.ts. Tables that predate `tenant_id` gain it here; on
/// tables that already have it the statement fails and the failure is ignored.
pub const GUARDED: [&str; 2] = [
    "ALTER TABLE saved_workflows ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
    "ALTER TABLE workflow_runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
];

pub const SCHEMA_NAME: &str = "automations";

pub fn schema_version() -> String {
    schema_fingerprint(&[SCHEMA[0], SCHEMA[1], GUARDED[0], GUARDED[1]])
}

/// Whether this isolate has already checked the schema. One per isolate, like the TypeScript
/// module-level `schemaReady`.
#[derive(Default)]
pub struct SchemaState(Cell<bool>);

impl SchemaState {
    pub const fn new() -> Self {
        SchemaState(Cell::new(false))
    }
}

/// The store: a database, the runtime, and this isolate's schema state.
pub struct Store<'a, D: Db, R: Runtime> {
    pub db: &'a D,
    pub rt: &'a R,
    pub schema: &'a SchemaState,
}

#[derive(Debug, PartialEq)]
pub enum StoreError {
    /// `StoreError` in store.ts: the workflow does not exist for this caller. The message is
    /// the response's `detail`.
    NotFound(String),
    Fault(Fault),
}

impl From<Fault> for StoreError {
    fn from(fault: Fault) -> Self {
        StoreError::Fault(fault)
    }
}

fn not_found(id: &str) -> StoreError {
    StoreError::NotFound(format!("no saved workflow '{id}'"))
}

/// A request value at the point the TypeScript serialises or binds it.
fn serialised(field: &Field, what: &str) -> Result<Raw, Fault> {
    field.value().cloned().ok_or_else(|| Fault::new(format!("{what} cannot be serialised")))
}

/// `row.tenant_id ?? "system"`, assigned back onto the row.
fn default_tenant(row: &mut Object) {
    if row.get("tenant_id").is_none_or(Raw::is_null) {
        row.set("tenant_id", Raw::string("system"));
    }
}

pub struct WorkflowPatch {
    pub name: Field,
    pub trigger_event: Field,
    pub workflow: Field,
}

impl<D: Db, R: Runtime> Store<'_, D, R> {
    /// One version check per cold isolate; the migration only when the statements changed.
    async fn ensure_schema(&self) -> Result<(), Fault> {
        if self.schema.0.get() {
            return Ok(());
        }
        let version = schema_version();
        if needs_migration(self.db, SCHEMA_NAME, &version).await {
            for statement in SCHEMA {
                self.db.run(statement, &[]).await?;
            }
            for statement in GUARDED {
                // The column may already exist; SQLite has no ADD COLUMN IF NOT EXISTS.
                let _ = self.db.run(statement, &[]).await;
            }
            record_version(self.db, self.rt, SCHEMA_NAME, &version).await;
        }
        self.schema.0.set(true);
        Ok(())
    }

    /// `toWorkflow(row)`: the row as stored, with `workflow` parsed back from its JSON text.
    fn to_workflow(&self, mut row: Object) -> Result<Object, Fault> {
        default_tenant(&mut row);
        let stored = row.get("workflow").cloned().ok_or_else(|| Fault::new("saved_workflows.workflow is missing"))?;
        // JSON.parse(row.workflow). The column is written as text; null, a number or a boolean
        // would be coerced to that same text by JSON.parse, and anything else cannot be parsed.
        let workflow = match stored.decode_string() {
            Some(text) => self.rt.json_normalize(&text).ok_or_else(|| Fault::new("saved_workflows.workflow is not JSON"))?,
            None if matches!(
                stored.kind(),
                basyrix_http::json::Kind::Null | basyrix_http::json::Kind::Number | basyrix_http::json::Kind::Bool
            ) =>
            {
                stored
            }
            None => return Err(Fault::new("saved_workflows.workflow is not JSON text")),
        };
        row.set("workflow", workflow);
        Ok(row)
    }

    /// Summaries, newest-updated first, as a JSON array.
    pub async fn list_workflows(&self, tenant: Option<&str>) -> Result<String, Fault> {
        self.ensure_schema().await?;
        let rows = match tenant {
            None => self.db.all("SELECT id, tenant_id, name, updated_at FROM saved_workflows ORDER BY updated_at DESC", &[]).await?,
            Some(tenant) => {
                self.db
                    .all(
                        "SELECT id, tenant_id, name, updated_at FROM saved_workflows WHERE tenant_id = ? ORDER BY updated_at DESC",
                        &[Bind::text(tenant)],
                    )
                    .await?
            }
        };
        let items: Vec<String> = rows
            .into_iter()
            .map(|mut row| {
                default_tenant(&mut row);
                row.to_json()
            })
            .collect();
        Ok(basyrix_http::json::array(&items))
    }

    pub async fn create_workflow(&self, name: &Raw, trigger_event: &Raw, workflow: &Field, tenant_id: &str) -> Result<Object, Fault> {
        self.ensure_schema().await?;
        let now = self.rt.now_iso();
        let workflow = serialised(workflow, "workflow")?;
        let id = self.rt.random_uuid();
        let mut row = Object::new();
        row.set("id", Raw::string(&id))
            .set("tenant_id", Raw::string(tenant_id))
            .set("name", name.clone())
            .set("trigger_event", trigger_event.clone())
            .set("workflow", workflow.clone())
            .set("created_at", Raw::string(&now))
            .set("updated_at", Raw::string(&now));
        self.db
            .run(
                "INSERT INTO saved_workflows (id, tenant_id, name, trigger_event, workflow, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                &[
                    Bind::text(id),
                    Bind::text(tenant_id),
                    Bind::Json(name.clone()),
                    Bind::Json(trigger_event.clone()),
                    Bind::text(workflow.as_str()),
                    Bind::text(now.as_str()),
                    Bind::text(now.as_str()),
                ],
            )
            .await?;
        Ok(row)
    }

    pub async fn get_workflow(&self, id: &str, tenant: Option<&str>) -> Result<Option<Object>, Fault> {
        self.ensure_schema().await?;
        let row = match tenant {
            None => self.db.first("SELECT * FROM saved_workflows WHERE id = ?", &[Bind::text(id)]).await?,
            Some(tenant) => {
                self.db.first("SELECT * FROM saved_workflows WHERE id = ? AND tenant_id = ?", &[Bind::text(id), Bind::text(tenant)]).await?
            }
        };
        row.map(|row| self.to_workflow(row)).transpose()
    }

    /// `patch.field ?? existing.field` for each field: null or absent keeps the stored value,
    /// anything else replaces it, whatever its type.
    pub async fn update_workflow(&self, id: &str, patch: &WorkflowPatch, tenant: Option<&str>) -> Result<Object, StoreError> {
        let Some(mut updated) = self.get_workflow(id, tenant).await? else { return Err(not_found(id)) };
        let choose = |field: &Field, column: &str| -> Result<Raw, Fault> {
            if field.is_nullish() {
                updated.get(column).cloned().ok_or_else(|| Fault::new(format!("saved_workflows.{column} is missing")))
            } else {
                serialised(field, column)
            }
        };
        let (name, trigger_event, workflow) =
            (choose(&patch.name, "name")?, choose(&patch.trigger_event, "trigger_event")?, choose(&patch.workflow, "workflow")?);
        let now = self.rt.now_iso();
        updated
            .set("name", name.clone())
            .set("trigger_event", trigger_event.clone())
            .set("workflow", workflow.clone())
            .set("updated_at", Raw::string(&now));
        let mut binds = vec![Bind::Json(name), Bind::Json(trigger_event), Bind::text(workflow.as_str()), Bind::text(now), Bind::text(id)];
        let sql = match tenant {
            None => "UPDATE saved_workflows SET name = ?, trigger_event = ?, workflow = ?, updated_at = ? WHERE id = ?",
            Some(tenant) => {
                binds.push(Bind::text(tenant));
                "UPDATE saved_workflows SET name = ?, trigger_event = ?, workflow = ?, updated_at = ? WHERE id = ? AND tenant_id = ?"
            }
        };
        self.db.run(sql, &binds).await?;
        Ok(updated)
    }

    /// Deletes the workflow and its run history.
    pub async fn delete_workflow(&self, id: &str, tenant: Option<&str>) -> Result<(), StoreError> {
        if self.get_workflow(id, tenant).await?.is_none() {
            return Err(not_found(id));
        }
        match tenant {
            None => {
                self.db.run("DELETE FROM saved_workflows WHERE id = ?", &[Bind::text(id)]).await?;
                self.db.run("DELETE FROM workflow_runs WHERE workflow_id = ?", &[Bind::text(id)]).await?;
            }
            Some(tenant) => {
                self.db.run("DELETE FROM saved_workflows WHERE id = ? AND tenant_id = ?", &[Bind::text(id), Bind::text(tenant)]).await?;
                self.db
                    .run("DELETE FROM workflow_runs WHERE workflow_id = ? AND tenant_id = ?", &[Bind::text(id), Bind::text(tenant)])
                    .await?;
            }
        }
        Ok(())
    }

    /// Logs a run. The run belongs to the workflow's tenant, which for a platform operator is
    /// not the caller's own.
    pub async fn add_run(&self, workflow_id: &str, halted: bool, summary: &Raw, tenant: Option<&str>) -> Result<Object, StoreError> {
        let Some(existing) = self.get_workflow(workflow_id, tenant).await? else { return Err(not_found(workflow_id)) };
        let tenant_id = existing.get("tenant_id").cloned().unwrap_or_else(|| Raw::string("system"));
        let ts = self.rt.now_iso();
        let id = self.rt.random_uuid();
        let mut run = Object::new();
        run.set("id", Raw::string(&id))
            .set("tenant_id", tenant_id.clone())
            .set("workflow_id", Raw::string(workflow_id))
            .set("ts", Raw::string(&ts))
            .set("halted", Raw::bool(halted))
            .set("summary", summary.clone());
        self.db
            .run(
                "INSERT INTO workflow_runs (id, tenant_id, workflow_id, ts, halted, summary) VALUES (?, ?, ?, ?, ?, ?)",
                &[
                    Bind::text(id),
                    Bind::Json(tenant_id),
                    Bind::text(workflow_id),
                    Bind::text(ts),
                    Bind::int(i64::from(halted)),
                    Bind::Json(summary.clone()),
                ],
            )
            .await?;
        Ok(run)
    }

    /// Runs, newest first, as a JSON array.
    pub async fn list_runs(&self, workflow_id: &str, tenant: Option<&str>) -> Result<String, StoreError> {
        if self.get_workflow(workflow_id, tenant).await?.is_none() {
            return Err(not_found(workflow_id));
        }
        let rows = match tenant {
            None => self.db.all("SELECT * FROM workflow_runs WHERE workflow_id = ? ORDER BY ts DESC", &[Bind::text(workflow_id)]).await?,
            Some(tenant) => {
                self.db
                    .all(
                        "SELECT * FROM workflow_runs WHERE workflow_id = ? AND tenant_id = ? ORDER BY ts DESC",
                        &[Bind::text(workflow_id), Bind::text(tenant)],
                    )
                    .await?
            }
        };
        let items: Vec<String> = rows
            .into_iter()
            .map(|mut row| {
                default_tenant(&mut row);
                let halted = row.get("halted").is_some_and(Raw::is_truthy);
                row.set("halted", Raw::bool(halted));
                row.to_json()
            })
            .collect();
        Ok(basyrix_http::json::array(&items))
    }
}
