//! Visible, Windows-first sensor. No arbitrary shell or remote file operations.
//! Network and command executors are separate so tests never change the host.
pub mod sysmon;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Scan,
    Scream,
    Lock,
    Isolate,
    Release,
}
impl Action {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "scan" => Self::Scan,
            "scream" => Self::Scream,
            "lock" => Self::Lock,
            "isolate" => Self::Isolate,
            "release" => Self::Release,
            _ => return None,
        })
    }
}
pub trait Executor {
    fn execute(&mut self, action: &Action) -> Result<&'static str, &'static str>;
}
pub struct DryRun;
impl Executor for DryRun {
    fn execute(&mut self, _: &Action) -> Result<&'static str, &'static str> {
        Ok("dry_run")
    }
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct State {
    #[serde(default)]
    pub sysmon_cursor: u64,
    #[serde(default)]
    pub telemetry_health: String,
    pub queue: Vec<Value>,
    #[serde(default)]
    pub connections: std::collections::BTreeSet<String>,
    pub pending_results: Vec<Value>,
    pub seen_commands: Vec<String>,
    pub processes: BTreeMap<u32, Process>,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
    pub started: String,
}
pub fn image_name(value: &str) -> String {
    value
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}
pub fn detection(image: &str, command: &str) -> Option<(&'static str, &'static str)> {
    let name = image.to_ascii_lowercase();
    let args = command.to_ascii_lowercase();
    if ["powershell.exe", "pwsh.exe"].contains(&name.as_str())
        && args
            .split_whitespace()
            .any(|s| ["-enc", "-encodedcommand", "-e"].contains(&s))
    {
        Some(("encoded_powershell", "medium"))
    } else if name == "mshta.exe"
        && (args.contains("http://") || args.contains("https://") || args.contains("javascript:"))
    {
        Some(("remote_mshta", "high"))
    } else if ["wscript.exe", "cscript.exe"].contains(&name.as_str())
        && (args.contains("\\appdata\\local\\temp\\") || args.contains("\\windows\\temp\\"))
    {
        Some(("suspicious_script_host", "medium"))
    } else {
        None
    }
}
pub fn event(kind: &str, metadata: Value) -> Value {
    json!({"event_id":uuid::Uuid::new_v4().to_string(),"kind":kind,"metadata":metadata})
}
pub fn process_delta(
    previous: &BTreeMap<u32, Process>,
    next: &BTreeMap<u32, Process>,
    observed_at: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (pid, p) in next {
        if previous.get(pid) != Some(p) {
            out.push(event(
                "process_start",
                json!({"pid":pid,"ppid":p.ppid,"image":p.image,"observed_at":observed_at}),
            ));
        }
    }
    for (pid, p) in previous {
        if next.get(pid) != Some(p) {
            out.push(event(
                "process_exit",
                json!({"pid":pid,"ppid":p.ppid,"image":p.image,"observed_at":observed_at}),
            ));
        }
    }
    out
}
/// Complement all IPv4 addresses except the pinned control-channel destinations. Explicit block
/// rules take precedence over existing allows. IPv6 is blocked separately while isolated.
pub fn blocked_ipv4(allowed: &[Ipv4Addr]) -> Vec<String> {
    let mut values: Vec<u32> = allowed.iter().map(|ip| u32::from(*ip)).collect();
    values.sort_unstable();
    values.dedup();
    let mut start = 0_u64;
    let mut ranges = Vec::new();
    for value in values {
        let value = u64::from(value);
        if start < value {
            ranges.push(format!(
                "{}-{}",
                Ipv4Addr::from(start as u32),
                Ipv4Addr::from((value - 1) as u32)
            ));
        }
        start = value + 1;
    }
    if start <= u64::from(u32::MAX) {
        ranges.push(format!("{}-255.255.255.255", Ipv4Addr::from(start as u32)));
    }
    ranges
}
pub fn accept_command<E: Executor>(
    state: &mut State,
    command: &Value,
    now_ms: u64,
    executor: &mut E,
    expires_ms: Option<u64>,
) -> Option<Value> {
    let id = command.get("id")?.as_str()?;
    if uuid::Uuid::parse_str(id).is_err() || state.seen_commands.iter().any(|s| s == id) {
        return None;
    }
    expires_ms.filter(|e| *e > now_ms && *e - now_ms <= 600_000)?;
    // The caller persists this claim before invoking an executor, and stores the result after.
    state.seen_commands.push(id.into());
    if state.seen_commands.len() > 4096 {
        state.seen_commands.drain(..2048);
    }
    let (status, code) = match Action::parse(command.get("kind")?.as_str()?) {
        Some(action) => match executor.execute(&action) {
            Ok("dry_run") => ("dry_run", "dry_run"),
            Ok(code) => ("succeeded", code),
            Err("unsupported") => ("unsupported", "unsupported"),
            Err(code) => ("failed", code),
        },
        None => ("unsupported", "unsupported"),
    };
    Some(json!({"command_id":id,"status":status,"code":code}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_arbitrary_remote_execution() {
        for action in ["shell", "wipe", "kill", "download", "lock;whoami"] {
            assert!(Action::parse(action).is_none());
        }
    }
    #[test]
    fn isolation_complement_keeps_only_control_ips() {
        let ips = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 2),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        let ranges = blocked_ipv4(&ips);
        assert_eq!(ranges, vec!["0.0.0.0-1.1.1.0", "1.1.1.3-255.255.255.254"]);
        assert_eq!(
            blocked_ipv4(&[Ipv4Addr::UNSPECIFIED]),
            vec!["0.0.0.1-255.255.255.255"]
        );
    }
    #[test]
    fn telemetry_minimizes_and_detects_without_exporting_commandlines() {
        assert_eq!(
            image_name(r"C:\Users\someone\secret\powershell.exe"),
            "powershell.exe"
        );
        assert_eq!(
            detection("powershell.exe", "powershell -enc secretpayload"),
            Some(("encoded_powershell", "medium"))
        );
        assert_eq!(detection("powershell.exe", "powershell Get-Date"), None);
        assert_eq!(
            detection("mshta.exe", "mshta https://example.test/x"),
            Some(("remote_mshta", "high"))
        );
    }
    #[test]
    fn process_reuse_emits_exit_and_start() {
        let p = Process {
            pid: 1,
            ppid: 0,
            image: "a.exe".into(),
            started: "1".into(),
        };
        let mut q = p.clone();
        q.started = "2".into();
        let events = process_delta(
            &BTreeMap::from([(1, p)]),
            &BTreeMap::from([(1, q)]),
            "2026-11-16T00:00:00Z",
        );
        assert_eq!(events.len(), 2);
    }
    #[test]
    fn commands_expire_dedupe_and_use_dry_run_in_tests() {
        let mut state = State::default();
        let c = json!({"id":uuid::Uuid::new_v4().to_string(),"kind":"isolate"});
        assert!(accept_command(&mut state, &c, 100, &mut DryRun, Some(99)).is_none());
        assert_eq!(
            accept_command(&mut state, &c, 100, &mut DryRun, Some(200)).unwrap()["status"],
            "dry_run"
        );
        assert!(accept_command(&mut state, &c, 100, &mut DryRun, Some(200)).is_none());
    }
}
