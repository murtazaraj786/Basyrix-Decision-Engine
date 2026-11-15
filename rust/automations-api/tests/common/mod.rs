//! In-memory stand-in for the automations D1 binding: the Rust counterpart of
//! `services/automations-api/test/fake-d1.ts`. It covers only the statements `store.rs` issues.
#![allow(dead_code)] // Each test binary uses a different part of this module.

use std::cell::RefCell;

use basyrix_http::{Bind, Db, Fault, Object, Raw};

#[derive(Default)]
pub struct FakeD1 {
    pub workflows: RefCell<Vec<Object>>,
    pub runs: RefCell<Vec<Object>>,
    /// The recorded schema marker, as `_schema_versions` would hold it.
    pub version: RefCell<Option<String>>,
    /// Every statement passed to `run`, in order.
    pub log: RefCell<Vec<String>>,
    /// Every statement passed to `first` or `all`, in order.
    pub reads: RefCell<Vec<String>>,
}

fn raw(bind: &Bind) -> Raw {
    match bind {
        Bind::Text(text) => Raw::string(text),
        Bind::Json(raw) => raw.clone(),
    }
}

fn object(columns: &[&str], binds: &[Bind]) -> Object {
    let mut out = Object::new();
    for (column, bind) in columns.iter().zip(binds) {
        out.set(column, raw(bind));
    }
    out
}

/// Whether `row[column]` equals the bind at `index`; a missing bind means the statement has no
/// such condition.
fn matches(row: &Object, column: &str, binds: &[Bind], index: usize) -> bool {
    binds.get(index).is_none_or(|bind| row.get(column) == Some(&raw(bind)))
}

fn text(row: &Object, column: &str) -> String {
    row.get(column).and_then(Raw::decode_string).unwrap_or_default()
}

impl Db for FakeD1 {
    async fn first(&self, sql: &str, binds: &[Bind]) -> Result<Option<Object>, Fault> {
        self.reads.borrow_mut().push(sql.to_owned());
        if sql.starts_with("SELECT version FROM _schema_versions") {
            return match &*self.version.borrow() {
                Some(version) => Ok(Some(object(&["version"], &[Bind::text(version.as_str())]))),
                // A database that has never been migrated has no versions table at all.
                None => Err(Fault::new("no such table: _schema_versions")),
            };
        }
        if sql.starts_with("SELECT * FROM saved_workflows WHERE id = ?") {
            let tenant_index = if sql.contains("tenant_id = ?") { 1 } else { usize::MAX };
            return Ok(self
                .workflows
                .borrow()
                .iter()
                .find(|w| matches(w, "id", binds, 0) && matches(w, "tenant_id", binds, tenant_index))
                .cloned());
        }
        Err(Fault::new(format!("FakeD1: unsupported statement for first(): {sql}")))
    }

    async fn all(&self, sql: &str, binds: &[Bind]) -> Result<Vec<Object>, Fault> {
        self.reads.borrow_mut().push(sql.to_owned());
        if sql.starts_with("SELECT id, tenant_id, name, updated_at FROM saved_workflows") {
            let tenant_index = if sql.contains("tenant_id = ?") { 0 } else { usize::MAX };
            let mut rows: Vec<Object> =
                self.workflows.borrow().iter().filter(|w| matches(w, "tenant_id", binds, tenant_index)).cloned().collect();
            rows.sort_by_key(|w| std::cmp::Reverse(text(w, "updated_at")));
            return Ok(rows
                .iter()
                .map(|w| {
                    let mut summary = Object::new();
                    for column in ["id", "tenant_id", "name", "updated_at"] {
                        summary.set(column, w.get(column).cloned().unwrap_or_else(Raw::null));
                    }
                    summary
                })
                .collect());
        }
        if sql.starts_with("SELECT * FROM workflow_runs WHERE workflow_id = ?") {
            let tenant_index = if sql.contains("tenant_id = ?") { 1 } else { usize::MAX };
            let mut rows: Vec<Object> = self
                .runs
                .borrow()
                .iter()
                .filter(|r| matches(r, "workflow_id", binds, 0) && matches(r, "tenant_id", binds, tenant_index))
                .cloned()
                .collect();
            rows.sort_by_key(|r| std::cmp::Reverse(text(r, "ts")));
            return Ok(rows);
        }
        Err(Fault::new(format!("FakeD1: unsupported statement for all(): {sql}")))
    }

    async fn run(&self, sql: &str, binds: &[Bind]) -> Result<(), Fault> {
        self.log.borrow_mut().push(sql.to_owned());
        if sql.starts_with("CREATE TABLE") || sql.starts_with("ALTER TABLE") {
            return Ok(());
        }
        if sql.starts_with("INSERT OR REPLACE INTO _schema_versions") {
            if let Some(Bind::Text(version)) = binds.get(1) {
                *self.version.borrow_mut() = Some(version.clone());
            }
            return Ok(());
        }
        if sql.starts_with("INSERT INTO saved_workflows") {
            self.workflows
                .borrow_mut()
                .push(object(&["id", "tenant_id", "name", "trigger_event", "workflow", "created_at", "updated_at"], binds));
            return Ok(());
        }
        if sql.starts_with("UPDATE saved_workflows SET") {
            for row in self.workflows.borrow_mut().iter_mut().filter(|w| matches(w, "id", binds, 4) && matches(w, "tenant_id", binds, 5)) {
                for (column, bind) in ["name", "trigger_event", "workflow", "updated_at"].iter().zip(binds) {
                    row.set(column, raw(bind));
                }
            }
            return Ok(());
        }
        if sql.starts_with("DELETE FROM saved_workflows") {
            self.workflows.borrow_mut().retain(|w| !(matches(w, "id", binds, 0) && matches(w, "tenant_id", binds, 1)));
            return Ok(());
        }
        if sql.starts_with("DELETE FROM workflow_runs") {
            self.runs.borrow_mut().retain(|r| !(matches(r, "workflow_id", binds, 0) && matches(r, "tenant_id", binds, 1)));
            return Ok(());
        }
        if sql.starts_with("INSERT INTO workflow_runs") {
            self.runs.borrow_mut().push(object(&["id", "tenant_id", "workflow_id", "ts", "halted", "summary"], binds));
            return Ok(());
        }
        Err(Fault::new(format!("FakeD1: unsupported statement for run(): {sql}")))
    }
}

/// The decoded string value of a key in a JSON object reply or row.
pub fn field(object: &Object, key: &str) -> String {
    text(object, key)
}
