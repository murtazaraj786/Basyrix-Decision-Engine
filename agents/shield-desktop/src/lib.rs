//! Basyrix Shield desktop agent. The design, safeguards and what each platform can honestly do are
//! in `docs/shield-edr.md`; this crate is the agent side of `/spyshield/agent/*` in
//! `rust/spyshield-api/src/edr.rs`.
//!
//! What is built here:
//! - enrolment (company machines, with the organisation's code) and pairing (a personal device, with
//!   the token the web app showed once);
//! - the check-in loop, the command handler and the results it reports;
//! - commands: `lock`, `scream` and `scan` on Windows.
//!
//! What is not built yet, and so is never advertised to the backend: `isolate` and `release`
//! (firewall changes need a hand test on a real machine), `locate` (the Windows location service),
//! and the tray icon that safeguard 1 requires. Until the tray icon exists the agent runs as a
//! visible console process and must not be installed on anyone's machine.

pub mod api;
pub mod commands;
pub mod platform;
pub mod protect;
pub mod state;

#[cfg(windows)]
pub mod windows;

pub use api::{Api, Checkin, Command, Http};
pub use platform::{DryRun, Outcome, Platform};

/// Shown to the person at the machine before a company enrolment is accepted. The organisation's
/// name follows once enrolment succeeds, from the backend's own notice.
pub const NOTICE_BEFORE: &str = "Your organisation can manage this computer with Basyrix Shield. \
While the agent runs, an icon is always visible and every command sent to this computer is listed on it. \
Your organisation can ask for this computer's scan results, sound an alarm and lock it. \
Its location is never collected by this agent in this version. Your files, messages and screen are not read.";
