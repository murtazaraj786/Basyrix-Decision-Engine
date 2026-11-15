//! Handles the commands a check-in brings: one at a time, in order, each reported once.

use crate::api::{Api, Checkin, Command};
use crate::platform::{Outcome, Platform};

/// Runs one command and reports its result. A command this machine cannot perform is refused
/// here as well as by the backend, so an out-of-date backend cannot make the agent do more than
/// it reports.
pub fn handle(api: &dyn Api, platform: &dyn Platform, command: &Command) -> Result<(), String> {
    let outcome = if platform.supports(&command.kind) {
        match platform.perform(command) {
            Ok(outcome) => outcome,
            Err(error) => Outcome::failed(error),
        }
    } else {
        Outcome::failed(format!("this device cannot {}", command.kind))
    };
    api.result(&command.id, &outcome.to_body())
}

/// Handles every command in a check-in. Returns one line per command for the console log, so the
/// person at the machine sees what was received and what happened (safeguard 1).
pub fn handle_all(api: &dyn Api, platform: &dyn Platform, checkin: &Checkin) -> Vec<String> {
    checkin
        .commands
        .iter()
        .map(|command| {
            match handle(api, platform, command) {
                Ok(()) => format!("command {} ({}) from {}: done", command.id, command.kind, command.issued_by),
                Err(error) => format!("command {} ({}) from {}: result not recorded: {error}", command.id, command.kind, command.issued_by),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::Value;

    use super::*;
    use crate::platform::DryRun;

    #[derive(Default)]
    struct Recorder {
        results: RefCell<Vec<(String, Value)>>,
        fail_results: bool,
    }

    impl Api for Recorder {
        fn checkin(&self, _body: &Value) -> Result<Checkin, String> {
            Err("not used".into())
        }

        fn result(&self, command_id: &str, body: &Value) -> Result<(), String> {
            if self.fail_results {
                return Err("HTTP 409".into());
            }
            self.results.borrow_mut().push((command_id.to_owned(), body.clone()));
            Ok(())
        }
    }

    fn command(id: &str, kind: &str) -> Command {
        Command { id: id.into(), kind: kind.into(), issued_by: "the device owner".into(), message: None }
    }

    #[test]
    fn performs_supported_commands_in_order_and_reports_each_once() {
        let api = Recorder::default();
        let platform = DryRun::with(&["lock", "scream"]);
        let checkin = Checkin { poll_seconds: 30.0, lost: true, commands: vec![command("a", "lock"), command("b", "scream")] };

        let lines = handle_all(&api, &platform, &checkin);

        assert_eq!(*platform.performed.borrow(), vec!["lock", "scream"]);
        let results = api.results.borrow();
        assert_eq!(results.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
        assert_eq!(results[0].1, serde_json::json!({ "ok": true, "detail": "dry run: lock" }));
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("lock") && lines[0].contains("done"));
    }

    #[test]
    fn refuses_what_it_cannot_do_without_performing_it() {
        let api = Recorder::default();
        let platform = DryRun::with(&["scan"]);

        handle(&api, &platform, &command("c", "isolate")).unwrap();

        assert!(platform.performed.borrow().is_empty());
        assert_eq!(api.results.borrow()[0].1, serde_json::json!({ "ok": false, "detail": "this device cannot isolate" }));
    }

    #[test]
    fn a_failed_perform_is_reported_as_a_failed_command() {
        struct Broken;
        impl Platform for Broken {
            fn capabilities(&self) -> Vec<&'static str> {
                vec!["lock"]
            }
            fn perform(&self, _: &Command) -> Result<Outcome, String> {
                Err("LockWorkStation failed".into())
            }
        }
        let api = Recorder::default();
        handle(&api, &Broken, &command("d", "lock")).unwrap();
        assert_eq!(api.results.borrow()[0].1, serde_json::json!({ "ok": false, "detail": "LockWorkStation failed" }));
    }

    #[test]
    fn a_result_that_cannot_be_recorded_is_shown_not_hidden() {
        let api = Recorder { fail_results: true, ..Default::default() };
        let platform = DryRun::with(&["lock"]);
        let checkin = Checkin { poll_seconds: 30.0, lost: false, commands: vec![command("e", "lock")] };
        let lines = handle_all(&api, &platform, &checkin);
        assert!(lines[0].contains("result not recorded: HTTP 409"));
    }
}
