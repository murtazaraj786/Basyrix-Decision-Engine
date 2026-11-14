//! A port of `services/automations-api/test/store.test.ts`, test for test, followed by the
//! checks that tie this store to the TypeScript one on a shared database: the statements, the
//! schema marker and the once-per-isolate migration.

mod common;

use automations_api::store::{schema_version, SchemaState, Store, StoreError, WorkflowPatch, GUARDED, SCHEMA, SCHEMA_NAME};
use basyrix_http::testing::TestRuntime;
use basyrix_http::{Field, Raw};
use common::{field, FakeD1};
use pollster::block_on;

const WORKFLOW: &str = r#"{"id":"wf-1","name":"SOC Alert Triage","trigger":{"type":"event"},"steps":[]}"#;
/// The TypeScript store functions default their tenant argument to "system".
const SYSTEM: Option<&str> = Some("system");

struct Fixture {
    db: FakeD1,
    rt: TestRuntime,
    schema: SchemaState,
}

impl Fixture {
    fn new() -> Self {
        Fixture { db: FakeD1::default(), rt: TestRuntime::new(), schema: SchemaState::new() }
    }

    fn store(&self) -> Store<'_, FakeD1, TestRuntime> {
        Store { db: &self.db, rt: &self.rt, schema: &self.schema }
    }

    fn create(&self, name: &str, workflow: &str, tenant: &str) -> basyrix_http::Object {
        let workflow = Field::Value(Raw::trusted(workflow));
        block_on(self.store().create_workflow(&Raw::string(name), &Raw::string("{}"), &workflow, tenant)).unwrap()
    }
}

fn value(raw: &str) -> Field {
    Field::Value(Raw::trusted(raw))
}

fn patch(name: Field, workflow: Field) -> WorkflowPatch {
    WorkflowPatch { name, trigger_event: Field::Absent, workflow }
}

fn ids(json_array: &str) -> Vec<String> {
    let rows: Vec<serde_json::Value> = serde_json::from_str(json_array).unwrap();
    rows.iter().map(|row| row["id"].as_str().unwrap().to_owned()).collect()
}

// ---------------------------------------------------------------- store: saved workflow CRUD

#[test]
fn creates_a_workflow_and_retrieves_it_by_id() {
    let f = Fixture::new();
    let saved = f.create("SOC Alert Triage", WORKFLOW, "system");
    assert!(!field(&saved, "id").is_empty());
    let fetched = block_on(f.store().get_workflow(&field(&saved, "id"), SYSTEM)).unwrap().expect("found");
    assert_eq!(field(&fetched, "name"), "SOC Alert Triage");
    assert_eq!(fetched.get("workflow").unwrap().as_str(), WORKFLOW);
}

#[test]
fn returns_none_for_an_unknown_id() {
    let f = Fixture::new();
    assert!(block_on(f.store().get_workflow("nope", SYSTEM)).unwrap().is_none());
}

#[test]
fn lists_workflows_newest_updated_first() {
    let f = Fixture::new();
    let a = f.create("A", "{}", "system");
    let b = f.create("B", "{}", "system");
    let list = block_on(f.store().list_workflows(SYSTEM)).unwrap();
    assert_eq!(ids(&list), [field(&b, "id"), field(&a, "id")]);
}

#[test]
fn does_not_return_another_tenants_saved_workflow() {
    let f = Fixture::new();
    let a = f.create("A", "{}", "tenant-a");
    let b = f.create("B", "{}", "tenant-b");
    assert!(block_on(f.store().get_workflow(&field(&a, "id"), Some("tenant-b"))).unwrap().is_none());
    assert_eq!(ids(&block_on(f.store().list_workflows(Some("tenant-a"))).unwrap()), [field(&a, "id")]);
    assert_eq!(ids(&block_on(f.store().list_workflows(Some("tenant-b"))).unwrap()), [field(&b, "id")]);
    // No filter (a platform operator): every tenant.
    assert_eq!(ids(&block_on(f.store().list_workflows(None)).unwrap()).len(), 2);
    assert!(block_on(f.store().get_workflow(&field(&a, "id"), None)).unwrap().is_some());
}

#[test]
fn updates_a_workflows_name_and_definition() {
    let f = Fixture::new();
    let saved = f.create("old", WORKFLOW, "system");
    let renamed = r#"{"id":"wf-1","name":"renamed","trigger":{"type":"event"},"steps":[]}"#;
    let updated = block_on(f.store().update_workflow(&field(&saved, "id"), &patch(value("\"new\""), value(renamed)), SYSTEM)).unwrap();
    assert_eq!(field(&updated, "name"), "new");
    assert_eq!(updated.get("workflow").unwrap().as_str(), renamed);
    let fetched = block_on(f.store().get_workflow(&field(&saved, "id"), SYSTEM)).unwrap().unwrap();
    assert_eq!(fetched.to_json(), updated.to_json());
}

#[test]
fn errors_updating_an_unknown_id() {
    let f = Fixture::new();
    let error = block_on(f.store().update_workflow("nope", &patch(value("\"x\""), Field::Absent), SYSTEM)).unwrap_err();
    assert_eq!(error, StoreError::NotFound("no saved workflow 'nope'".into()));
}

#[test]
fn deletes_a_workflow_and_its_run_history() {
    let f = Fixture::new();
    let saved = f.create("x", "{}", "system");
    let id = field(&saved, "id");
    block_on(f.store().add_run(&id, false, &Raw::string("ok"), SYSTEM)).unwrap();
    block_on(f.store().delete_workflow(&id, SYSTEM)).unwrap();
    assert!(block_on(f.store().get_workflow(&id, SYSTEM)).unwrap().is_none());
    assert!(matches!(block_on(f.store().list_runs(&id, SYSTEM)), Err(StoreError::NotFound(_))));
    assert!(f.db.runs.borrow().is_empty());
}

#[test]
fn errors_deleting_an_unknown_id() {
    let f = Fixture::new();
    assert!(matches!(block_on(f.store().delete_workflow("nope", SYSTEM)), Err(StoreError::NotFound(_))));
}

// ---------------------------------------------------------------- store: run history

#[test]
fn logs_a_run_against_a_saved_workflow() {
    let f = Fixture::new();
    let saved = f.create("x", "{}", "system");
    let run = block_on(f.store().add_run(&field(&saved, "id"), false, &Raw::string("3/3 steps ok"), SYSTEM)).unwrap();
    assert_eq!(field(&run, "workflow_id"), field(&saved, "id"));
    assert_eq!(run.get("halted").unwrap().as_str(), "false");
}

#[test]
fn errors_logging_a_run_against_an_unknown_workflow() {
    let f = Fixture::new();
    assert!(matches!(block_on(f.store().add_run("nope", false, &Raw::string("x"), SYSTEM)), Err(StoreError::NotFound(_))));
}

#[test]
fn lists_runs_newest_first() {
    let f = Fixture::new();
    let id = field(&f.create("x", "{}", "system"), "id");
    let first = block_on(f.store().add_run(&id, false, &Raw::string("first"), SYSTEM)).unwrap();
    let second = block_on(f.store().add_run(&id, true, &Raw::string("second"), SYSTEM)).unwrap();
    let runs = block_on(f.store().list_runs(&id, SYSTEM)).unwrap();
    assert_eq!(ids(&runs), [field(&second, "id"), field(&first, "id")]);
    // Stored as 1 and 0, returned as booleans.
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&runs).unwrap();
    assert_eq!((parsed[0]["halted"].clone(), parsed[1]["halted"].clone()), (true.into(), false.into()));
    assert_eq!(f.db.runs.borrow()[1].get("halted").unwrap().as_str(), "1");
}

#[test]
fn errors_listing_runs_for_an_unknown_workflow() {
    let f = Fixture::new();
    assert!(matches!(block_on(f.store().list_runs("nope", SYSTEM)), Err(StoreError::NotFound(_))));
}

// ---------------------------------------------------------------- beyond the TypeScript suite

#[test]
fn response_objects_keep_the_typescript_key_order() {
    let f = Fixture::new();
    let saved = f.create("x", r#"{"b":1,"a":2}"#, "tenant-a");
    assert_eq!(saved.keys().collect::<Vec<_>>(), ["id", "tenant_id", "name", "trigger_event", "workflow", "created_at", "updated_at"]);
    assert_eq!(saved.get("created_at"), saved.get("updated_at"));
    let run = block_on(f.store().add_run(&field(&saved, "id"), true, &Raw::string("s"), Some("tenant-a"))).unwrap();
    assert_eq!(run.keys().collect::<Vec<_>>(), ["id", "tenant_id", "workflow_id", "ts", "halted", "summary"]);
}

#[test]
fn a_row_read_back_keeps_the_tables_column_order() {
    // A table that gained tenant_id by ALTER reports it last, and SELECT * rows are returned as is.
    let f = Fixture::new();
    f.db.workflows.borrow_mut().push(
        basyrix_http::Object::parse(r#"{"id":"legacy","name":"L","trigger_event":"{}","workflow":"{ \"steps\" : [ 1 ] }","created_at":"c","updated_at":"u","tenant_id":null}"#).unwrap(),
    );
    let fetched = block_on(f.store().get_workflow("legacy", None)).unwrap().unwrap();
    assert_eq!(
        fetched.to_json(),
        r#"{"id":"legacy","name":"L","trigger_event":"{}","workflow":{"steps":[1]},"created_at":"c","updated_at":"u","tenant_id":"system"}"#
    );
}

#[test]
fn nullish_patch_fields_keep_the_stored_value_and_others_replace_it() {
    let f = Fixture::new();
    let id = field(&f.create("orig", r#"{"steps":[1]}"#, "system"), "id");
    let keep = WorkflowPatch { name: value("null"), trigger_event: Field::Absent, workflow: value("null") };
    let kept = block_on(f.store().update_workflow(&id, &keep, SYSTEM)).unwrap();
    assert_eq!((field(&kept, "name").as_str(), kept.get("workflow").unwrap().as_str()), ("orig", r#"{"steps":[1]}"#));
    assert!(field(&kept, "updated_at") > field(&kept, "created_at"));

    let replace = WorkflowPatch { name: value("123"), trigger_event: value("\"\""), workflow: value("false") };
    let replaced = block_on(f.store().update_workflow(&id, &replace, SYSTEM)).unwrap();
    assert_eq!(replaced.get("name").unwrap().as_str(), "123");
    assert_eq!(replaced.get("trigger_event").unwrap().as_str(), "\"\"");
    assert_eq!(replaced.get("workflow").unwrap().as_str(), "false");
}

#[test]
fn a_run_belongs_to_the_workflows_tenant_not_the_callers() {
    let f = Fixture::new();
    let id = field(&f.create("x", "{}", "tenant-a"), "id");
    let run = block_on(f.store().add_run(&id, false, &Raw::string("ops run"), None)).unwrap();
    assert_eq!(field(&run, "tenant_id"), "tenant-a");
    assert_eq!(ids(&block_on(f.store().list_runs(&id, Some("tenant-a"))).unwrap()).len(), 1);
    assert!(matches!(block_on(f.store().list_runs(&id, Some("tenant-b"))), Err(StoreError::NotFound(_))));
}

#[test]
fn a_value_that_cannot_be_serialised_is_a_fault_not_a_stored_row() {
    let f = Fixture::new();
    let result = block_on(f.store().create_workflow(&Raw::string("x"), &Raw::string("{}"), &Field::Unserialisable, "system"));
    assert!(result.is_err());
    assert!(f.db.workflows.borrow().is_empty());
}

// ---------------------------------------------------------------- shared database with TypeScript

fn schema_vector() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/schema.json")).unwrap()
}

#[test]
fn schema_marker_matches_the_typescript_store() {
    // Produced by running services/automations-api/src/store.ts (see
    // services/contract-tests/vectors/generate.mjs). If this fails, the two Workers would each
    // treat the other's marker as stale and re-run the migration on every cold start.
    let vector = schema_vector();
    assert_eq!(SCHEMA_NAME, vector["name"]);
    assert_eq!(schema_version(), vector["version"].as_str().unwrap());
}

#[test]
fn migration_runs_the_typescript_statements_in_the_typescript_order() {
    let vector = schema_vector();
    let expected: Vec<&str> = vector["statements"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
    let f = Fixture::new();
    block_on(f.store().list_workflows(SYSTEM)).unwrap();
    assert_eq!(*f.db.log.borrow(), expected);
    assert_eq!(&expected[..2], SCHEMA);
    assert_eq!(&expected[2..4], GUARDED);
    assert_eq!(f.db.version.borrow().as_deref(), vector["version"].as_str());
}

#[test]
fn schema_is_checked_once_per_isolate_and_migrated_once_per_version() {
    let f = Fixture::new();
    block_on(f.store().list_workflows(SYSTEM)).unwrap();
    let migrated = f.db.log.borrow().len();
    let version_reads = || f.db.reads.borrow().iter().filter(|sql| sql.contains("_schema_versions")).count();
    assert_eq!(version_reads(), 1);
    // Same isolate: no further version read, no further DDL.
    block_on(f.store().list_workflows(SYSTEM)).unwrap();
    f.create("x", "{}", "system");
    assert_eq!(version_reads(), 1);
    assert_eq!(f.db.log.borrow().len(), migrated + 1);

    // A cold isolate on the same database: one version read, and no migration because the
    // recorded marker (which may have been written by the TypeScript Worker) matches.
    let cold = SchemaState::new();
    let store = Store { db: &f.db, rt: &f.rt, schema: &cold };
    block_on(store.list_workflows(SYSTEM)).unwrap();
    assert_eq!(version_reads(), 2);
    assert_eq!(f.db.log.borrow().len(), migrated + 1);

    // A marker from different statements: migrate again and record this version.
    *f.db.version.borrow_mut() = Some("00000000:4".into());
    let stale = SchemaState::new();
    let store = Store { db: &f.db, rt: &f.rt, schema: &stale };
    block_on(store.list_workflows(SYSTEM)).unwrap();
    assert_eq!(f.db.log.borrow().len(), migrated + 1 + 6);
    assert_eq!(f.db.version.borrow().as_deref(), Some(schema_version().as_str()));
}
