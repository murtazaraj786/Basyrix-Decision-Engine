//! `shield-agent`: enrol or pair this computer, run the check-in loop, show status, or remove the agent.
//!
//! The agent prints every command it receives and what happened to it. It is a visible console
//! process in this build: the tray icon that safeguard 1 requires is not built yet, so this binary
//! must not be installed on a machine whose person has not agreed to it.

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use serde_json::json;
use shield_desktop::{api, commands, state, Api, Http, NOTICE_BEFORE};

const USAGE: &str = "usage:
  shield-agent enrol --code CODE --name NAME [--base URL]   company computer, with the organisation's code
  shield-agent pair --token sdt_TOKEN [--base URL]           personal device, with the token the web app showed once
  shield-agent run                                          check in with Basyrix Shield until stopped
  shield-agent status                                       show what this computer is enrolled as
  shield-agent uninstall                                    remove the agent and tell Basyrix Shield";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn base_of(args: &[String]) -> String {
    flag(args, "--base")
        .or_else(|| std::env::var("SHIELD_BASE_URL").ok())
        .unwrap_or_else(|| api::DEFAULT_BASE.to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = state::state_dir();
    let outcome = match args.first().map(String::as_str) {
        Some("enrol") => enrol(&args, &dir),
        Some("pair") => pair(&args, &dir),
        Some("run") => run(&dir),
        Some("status") => status(&dir),
        Some("uninstall") => uninstall(&dir),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("shield-agent: {message}");
            ExitCode::FAILURE
        }
    }
}

fn confirm(question: &str) -> Result<bool, String> {
    print!("{question} Type YES to continue: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

fn enrol(args: &[String], dir: &Path) -> Result<(), String> {
    let code = flag(args, "--code").ok_or("enrol needs --code")?;
    let name = flag(args, "--name").ok_or("enrol needs --name")?;
    let base = base_of(args);
    if state::load(dir).is_ok() {
        return Err("this computer is already enrolled; run `shield-agent uninstall` first".into());
    }
    println!("{NOTICE_BEFORE}\n");
    if !confirm("Do you agree to this computer being managed this way?")? {
        return Err("enrolment cancelled; nothing was sent".into());
    }
    let (device_id, token, organisation, notice) = api::enrol(&base, &code, &name, "windows")?;
    state::save(dir, &state::State { base_url: base, device_id, organisation: organisation.clone() }, &token)?;
    println!("Enrolled with {organisation}.\n\n{notice}");
    Ok(())
}

fn pair(args: &[String], dir: &Path) -> Result<(), String> {
    let token = flag(args, "--token").ok_or("pair needs --token")?;
    if !token.starts_with("sdt_") {
        return Err("that is not a device token (they start with sdt_)".into());
    }
    let base = base_of(args);
    // Check the token before storing it: a mistyped token must not leave a broken enrolment behind.
    let probe = Http::new(&base, &token);
    probe.checkin(&json!({ "capabilities": [], "agent_version": env!("CARGO_PKG_VERSION") }))?;
    state::save(dir, &state::State { base_url: base, device_id: String::new(), organisation: String::new() }, &token)?;
    println!("Paired. Run `shield-agent run` to start checking in.");
    Ok(())
}

#[cfg(windows)]
fn platform() -> Result<Box<dyn shield_desktop::Platform>, String> {
    Ok(Box::new(shield_desktop::windows::WindowsPlatform))
}

#[cfg(not(windows))]
fn platform() -> Result<Box<dyn shield_desktop::Platform>, String> {
    Err("the agent runs on Windows in this build".into())
}

fn run(dir: &Path) -> Result<(), String> {
    let (saved, token) = state::load(dir)?;
    let api = Http::new(&saved.base_url, &token);
    let platform = platform()?;
    let who = if saved.organisation.is_empty() { "your device owner".to_owned() } else { saved.organisation.clone() };
    println!("Shield agent running for {who}. Every command is printed here. Press Ctrl+C to stop.");
    loop {
        let body = json!({ "capabilities": platform.capabilities(), "agent_version": env!("CARGO_PKG_VERSION") });
        let wait = match api.checkin(&body) {
            Ok(checkin) => {
                if checkin.lost {
                    println!("This device is marked lost by its owner.");
                }
                for line in commands::handle_all(&api, platform.as_ref(), &checkin) {
                    println!("{line}");
                }
                Duration::from_secs_f64(checkin.poll_seconds.clamp(30.0, 3600.0))
            }
            Err(error) => {
                eprintln!("check-in failed, retrying in 60 seconds: {error}");
                Duration::from_secs(60)
            }
        };
        thread::sleep(wait);
    }
}

fn status(dir: &Path) -> Result<(), String> {
    let (saved, _token) = state::load(dir)?;
    let owner = if saved.organisation.is_empty() { "personal device".to_owned() } else { format!("managed by {}", saved.organisation) };
    println!("enrolled: {owner}\nbackend: {}", saved.base_url);
    Ok(())
}

fn uninstall(dir: &Path) -> Result<(), String> {
    let (saved, token) = state::load(dir)?;
    // Tell the backend first. If it cannot be reached the local copy stays, so the removal can be
    // retried rather than leaving a live token with nobody holding it.
    api::uninstall(&saved.base_url, &token)?;
    state::forget(dir)?;
    println!("Removed. Basyrix Shield has recorded the removal in the owner's log.");
    Ok(())
}
