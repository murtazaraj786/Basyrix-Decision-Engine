//! What the agent can do on a machine. The check-in loop only ever talks to this trait, so the
//! same loop runs against Windows in production and against a recorder in the tests.

use std::cell::RefCell;

use serde_json::{json, Value};

use crate::api::Command;

/// The result of one command, as the backend's `POST .../result` takes it.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub ok: bool,
    pub detail: Option<String>,
    /// For `scan`: `{"artifacts": {...}}`, matched by the backend like any scan.
    pub scan: Option<Value>,
}

impl Outcome {
    pub fn done(detail: Option<String>) -> Outcome {
        Outcome { ok: true, detail, scan: None }
    }

    pub fn failed(detail: impl Into<String>) -> Outcome {
        Outcome { ok: false, detail: Some(detail.into()), scan: None }
    }

    pub fn to_body(&self) -> Value {
        let mut body = json!({ "ok": self.ok });
        if let Some(detail) = &self.detail {
            body["detail"] = json!(detail);
        }
        if let Some(scan) = &self.scan {
            body["scan"] = scan.clone();
        }
        body
    }
}

pub trait Platform {
    /// The commands this agent can perform. Reported at every check-in, so the backend never
    /// offers a command this machine cannot run.
    fn capabilities(&self) -> Vec<&'static str>;

    /// Performs one command. An error is reported to the owner as a failed command.
    fn perform(&self, command: &Command) -> Result<Outcome, String>;

    fn supports(&self, kind: &str) -> bool {
        self.capabilities().contains(&kind)
    }
}

/// Records what it was asked to do and performs nothing. Tests and CI use only this; no test
/// locks, sounds an alarm or changes the network on a real machine (docs/shield-edr.md, Testing).
#[derive(Default)]
pub struct DryRun {
    pub caps: Vec<&'static str>,
    pub performed: RefCell<Vec<String>>,
}

impl DryRun {
    pub fn with(caps: &[&'static str]) -> DryRun {
        DryRun { caps: caps.to_vec(), performed: RefCell::new(Vec::new()) }
    }
}

impl Platform for DryRun {
    fn capabilities(&self) -> Vec<&'static str> {
        self.caps.clone()
    }

    fn perform(&self, command: &Command) -> Result<Outcome, String> {
        self.performed.borrow_mut().push(command.kind.clone());
        Ok(Outcome::done(Some(format!("dry run: {}", command.kind))))
    }
}
