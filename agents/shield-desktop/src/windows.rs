//! The Windows platform. It uses the tools Windows ships with (`rundll32`, PowerShell, `tasklist`,
//! `reg`, `netstat`) rather than native code, so every action here is one a person could run by
//! hand and read in the process list.

use std::collections::BTreeSet;
use std::process::{Command as Proc, Stdio};

use serde_json::{json, Value};

use crate::api::Command;
use crate::platform::{Outcome, Platform};

/// Caps keep one scan's payload inside the backend's limits (5,000 entries per list).
const MAX_PROCESSES: usize = 2000;
const MAX_IPS: usize = 2000;
const MAX_AUTORUNS: usize = 500;

#[derive(Default)]
pub struct WindowsPlatform;

impl Platform for WindowsPlatform {
    /// `isolate` and `release` are deliberately absent: they change the firewall, and that is built
    /// only after a hand test on a real machine. `locate` waits for the Windows location service.
    fn capabilities(&self) -> Vec<&'static str> {
        vec!["lock", "scream", "scan"]
    }

    fn perform(&self, command: &Command) -> Result<Outcome, String> {
        match command.kind.as_str() {
            "lock" => lock(command.message.as_deref()),
            "scream" => scream(),
            "scan" => scan(),
            other => Err(format!("{other} is not built in this agent")),
        }
    }
}

/// Locks the session. Showing the owner's message on the lock screen is not built yet, so the
/// result says so; the owner sees that in the log rather than assuming it was shown.
fn lock(message: Option<&str>) -> Result<Outcome, String> {
    let status = Proc::new("rundll32.exe")
        .args(["user32.dll,LockWorkStation"])
        .status()
        .map_err(|e| format!("could not lock the session: {e}"))?;
    if !status.success() {
        return Err("LockWorkStation failed".into());
    }
    let detail = match message {
        Some(text) => format!("locked; the message was not displayed on this build: {text}"),
        None => "locked".to_owned(),
    };
    Ok(Outcome::done(Some(detail)))
}

/// Starts an alarm sound that repeats for about half a minute. It plays at the current system
/// volume: forcing full volume is not built. The process is detached, so the agent keeps running.
fn scream() -> Result<Outcome, String> {
    let script = "for($i=0;$i -lt 20;$i++){ [System.Media.SystemSounds]::Exclamation.Play(); Start-Sleep -Milliseconds 1500 }";
    Proc::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start the alarm: {e}"))?;
    Ok(Outcome::done(Some("alarm started at the current system volume".into())))
}

/// Collects what a spyware check needs: running processes, autostart entries and remote addresses
/// with a live connection. It sends names and addresses only, never file contents.
fn scan() -> Result<Outcome, String> {
    let processes = running_processes()?;
    let autoruns = autorun_values();
    let ips = remote_addresses()?;
    let detail = format!("{} processes, {} autostart entries, {} remote addresses", processes.len(), autoruns.len(), ips.len());
    let artifacts = json!({
        "processes": processes,
        "file_paths": autoruns,
        "ips": ips,
    });
    Ok(Outcome { ok: true, detail: Some(detail), scan: Some(json!({ "artifacts": artifacts })) })
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Proc::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("could not run {program}: {e}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// `tasklist /FO CSV /NH` rows look like `"svchost.exe","1234","Services","0","12,000 K"`.
fn running_processes() -> Result<Vec<Value>, String> {
    let text = run("tasklist", &["/FO", "CSV", "/NH"])?;
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let name = line.trim_start_matches('"').split("\",\"").next().unwrap_or("").trim_end_matches('"');
        if !name.is_empty() && name.len() <= 256 {
            names.insert(name.to_owned());
        }
    }
    Ok(names.into_iter().take(MAX_PROCESSES).map(|name| json!({ "name": name })).collect())
}

/// The value of every autostart entry under the Run keys, for both hives.
fn autorun_values() -> Vec<String> {
    let mut values = BTreeSet::new();
    for key in [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"] {
        // A missing key is normal (no entries of that kind): read failures add nothing.
        let Ok(text) = run("reg", &["query", key]) else { continue };
        for line in text.lines() {
            if !line.starts_with("    ") {
                continue;
            }
            if let Some(value) = registry_value(line) {
                if value.len() <= 512 {
                    values.insert(value);
                }
            }
        }
    }
    values.into_iter().take(MAX_AUTORUNS).collect()
}

/// `    Name    REG_SZ    C:\path\app.exe --arg` gives `C:\path\app.exe --arg`. The value may hold
/// spaces, so only the first token after the name is taken as the type.
fn registry_value(line: &str) -> Option<String> {
    let start = line.find("REG_")?;
    let after_type = line[start..].find(char::is_whitespace).map(|i| start + i)?;
    let value = line[after_type..].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Remote addresses of established TCP connections, from `netstat -ano -p TCP`. Loopback, unspecified
/// and listening-only rows are left out.
fn remote_addresses() -> Result<Vec<String>, String> {
    let text = run("netstat", &["-ano", "-p", "TCP"])?;
    let mut ips = BTreeSet::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] != "TCP" || fields[3] != "ESTABLISHED" {
            continue;
        }
        // IPv6 addresses are `[addr]:port`; IPv4 is `addr:port`.
        let Some((host, _port)) = fields[2].rsplit_once(':') else { continue };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.starts_with("127.") || host == "0.0.0.0" || host == "::" || host == "::1" {
            continue;
        }
        ips.insert(host.to_owned());
    }
    Ok(ips.into_iter().take(MAX_IPS).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_values_keep_spaces_and_arguments() {
        assert_eq!(
            registry_value(r"    OneDrive    REG_SZ    C:\Program Files\OneDrive\OneDrive.exe /background").as_deref(),
            Some(r"C:\Program Files\OneDrive\OneDrive.exe /background")
        );
        assert_eq!(registry_value("    Empty    REG_SZ    "), None);
        assert_eq!(registry_value("HKEY_CURRENT_USER\\Software\\Run"), None);
    }

    #[test]
    fn offers_only_what_it_implements() {
        let caps = WindowsPlatform.capabilities();
        assert_eq!(caps, vec!["lock", "scream", "scan"]);
        assert!(!caps.contains(&"isolate") && !caps.contains(&"locate") && !caps.contains(&"release"));
    }
}
