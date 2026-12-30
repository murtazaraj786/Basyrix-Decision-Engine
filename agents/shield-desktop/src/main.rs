mod browser_setup;

use base64::Engine as _;
use reqwest::blocking::Client;
use serde_json::{json, Value};
use shield_desktop::{
    blocked_ipv4, detection, event, image_name, process_delta, Action, Executor, Process, State,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HOST: &str = "spyshield-api-rs.basyrix.workers.dev";
const API: &str = "https://spyshield-api-rs.basyrix.workers.dev/spyshield";
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn powershell(script: &str, input: Option<&str>) -> Result<String, &'static str> {
    powershell_impl(script, input, None, false)
}
fn powershell_browser(script: &str) -> Result<String, &'static str> {
    powershell_impl(script, None, None, true)
}
fn powershell_browser_path(script: &str, path: &Path) -> Result<String, &'static str> {
    // Only a local path, never script text; no prompts, profile data or credentials.
    powershell_impl(script, None, Some(path), true)
}
fn powershell_impl(
    script: &str,
    input: Option<&str>,
    browser_path: Option<&Path>,
    encode_browser_script: bool,
) -> Result<String, &'static str> {
    if !cfg!(windows) {
        return Err("unsupported");
    }
    let system_root =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("system_root_unavailable")?);
    if !system_root.is_absolute() {
        return Err("system_root_unavailable");
    }
    let shell = system_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut command = Command::new(shell);
    command.env_remove("SHIELD_BROWSER_SETUP_PATH");
    if let Some(path) = browser_path {
        command.env("SHIELD_BROWSER_SETUP_PATH", path.as_os_str());
    }
    command.args(["-NoProfile", "-NonInteractive"]);
    // Windows PowerShell expects UTF-16LE for -EncodedCommand; this is standard argument
    // transport, not encryption. Only fixed reviewed browser scripts use it; paths stay data.
    if encode_browser_script {
        let bytes: Vec<_> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        command
            .arg("-EncodedCommand")
            .arg(base64::engine::general_purpose::STANDARD.encode(bytes));
    } else {
        command.args(["-Command", script]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Controlled unit fixtures contain only dummy temp paths. Production never echoes
        // PowerShell errors (which could include local path or credential data).
        .stderr(if cfg!(test) && encode_browser_script {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|_| "powershell_unavailable")?;
    if let Some(input) = input {
        child
            .stdin
            .take()
            .ok_or("stdin_unavailable")?
            .write_all(input.as_bytes())
            .map_err(|_| "stdin_failed")?;
    }
    // Close stdin even when there is no input, and drain stdout while the child is running.
    // Process inventories can exceed a pipe buffer; waiting before reading deadlocks on Windows.
    drop(child.stdin.take());
    let stdout = child.stdout.take().ok_or("stdout_unavailable")?;
    let output = std::thread::spawn(move || {
        let mut out = String::new();
        stdout
            .take(8 * 1024 * 1024)
            .read_to_string(&mut out)
            .map(|_| out)
    });
    // All scripts are local constants or contain validated numeric IP ranges only. Never execute
    // remote command text. Error output is suppressed because Windows may echo sensitive fields.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err("windows_operation_failed");
                }
                return output
                    .join()
                    .map_err(|_| "stdout_failed")?
                    .map_err(|_| "stdout_failed");
            }
            Ok(None) => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = output.join();
                    return Err("windows_operation_timeout");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return Err("windows_operation_failed"),
        }
    }
}
fn folder() -> Result<PathBuf, String> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or("Windows LOCALAPPDATA is required")?;
    let path = PathBuf::from(root).join("Basyrix").join("Shield");
    fs::create_dir_all(&path).map_err(|_| "Cannot create the user configuration directory")?;
    Ok(path)
}
fn save(path: &Path, state: &State) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    fs::write(
        &temp,
        serde_json::to_vec(state).map_err(|_| "Cannot encode local state")?,
    )
    .map_err(|_| "Cannot save local evidence")?;
    // Windows rename does not replace the destination. Use a backup so interruption never causes
    // an enrolled machine to forget executed commands or unsent evidence.
    let backup = path.with_extension("bak");
    if backup.exists() {
        fs::remove_file(&backup).map_err(|_| "Cannot replace state backup")?;
    }
    if path.exists() {
        fs::rename(path, &backup).map_err(|_| "Cannot back up state")?;
    }
    fs::rename(temp, path).map_err(|_| "Cannot commit local state")?;
    Ok(())
}
fn load(path: &Path) -> Result<State, String> {
    for candidate in [path.to_owned(), path.with_extension("bak")] {
        if let Ok(bytes) = fs::read(candidate) {
            if let Ok(state) = serde_json::from_slice(&bytes) {
                return Ok(state);
            }
        }
    }
    if path.exists() || path.with_extension("bak").exists() {
        Err("Local state is unreadable. Restore it before executing commands.".into())
    } else {
        Ok(State::default())
    }
}
fn token(dir: &Path) -> Result<String, String> {
    let encrypted = fs::read_to_string(dir.join("device.dpapi"))
        .map_err(|_| "Run shield-desktop enroll first")?;
    powershell("Add-Type -AssemblyName System.Security; $s=[Console]::In.ReadToEnd(); [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($s),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))",Some(&encrypted)).map(|s|s.trim().to_owned()).map_err(str::to_owned)
}
fn client() -> Result<(Client, Vec<Ipv4Addr>), String> {
    let ips: Vec<Ipv4Addr> = (HOST, 443)
        .to_socket_addrs()
        .map_err(|_| "Cannot resolve the Shield control channel")?
        .filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            _ => None,
        })
        .collect();
    if ips.is_empty() {
        return Err("An IPv4 control-channel destination is required for this sensor".into());
    }
    let addresses: Vec<_> = ips.iter().map(|ip| SocketAddr::from((*ip, 443))).collect();
    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .resolve_to_addrs(HOST, &addresses)
        .build()
        .map_err(|_| "Cannot configure TLS")?;
    Ok((client, ips))
}
fn post(client: &Client, token: &str, path: &str, data: &Value) -> Result<Value, String> {
    let response = client
        .post(format!("{API}{path}"))
        .header("x-shield-device", token)
        .json(data)
        .send()
        .map_err(|_| "Shield is unreachable; evidence stays queued")?;
    if !response.status().is_success() {
        return Err(format!(
            "Shield rejected the request ({}).",
            response.status().as_u16()
        ));
    }
    let mut bytes = Vec::new();
    response
        .take(262145)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read Shield response")?;
    if bytes.len() > 262144 {
        return Err("Shield response exceeds the limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "Shield returned an invalid response".into())
}
fn collect(
    previous: &BTreeMap<u32, Process>,
) -> Result<(BTreeMap<u32, Process>, Vec<Value>), String> {
    let script="$ErrorActionPreference='Stop'; $OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); $items=@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CreationDate,CommandLine); @{at=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');processes=$items}|ConvertTo-Json -Depth 4 -Compress";
    let raw = powershell(script, None).map_err(str::to_owned)?;
    let snapshot: Value =
        serde_json::from_str(&raw).map_err(|_| "Cannot parse Windows process snapshot")?;
    let observed = snapshot["at"].as_str().ok_or("Snapshot has no timestamp")?;
    let mut next = BTreeMap::new();
    let mut detections = Vec::new();
    for p in snapshot["processes"]
        .as_array()
        .ok_or("Snapshot has no processes")?
    {
        let Some(pid) = p["ProcessId"].as_u64().filter(|n| *n <= u32::MAX as u64) else {
            continue;
        };
        let image = image_name(p["Name"].as_str().unwrap_or("unknown"));
        let process = Process {
            pid: pid as u32,
            ppid: p["ParentProcessId"].as_u64().unwrap_or(0) as u32,
            image,
            started: p["CreationDate"].to_string(),
        };
        if previous.get(&(pid as u32)) != Some(&process) {
            if let Some((rule, severity)) =
                detection(&process.image, p["CommandLine"].as_str().unwrap_or(""))
            {
                detections.push(event(
                    "detection",
                    json!({"rule_id":rule,"severity":severity,"pid":pid,"image":process.image,"observed_at":observed}),
                ));
            }
        }
        next.insert(pid as u32, process);
    }
    // Raw command lines are used only for the three local behavioural rules, then dropped.
    detections.extend(process_delta(previous, &next, observed));
    Ok((next, detections))
}
fn collect_sysmon(state: &mut State) -> Result<(), String> {
    let room = 1000_usize.saturating_sub(state.queue.len());
    if room < 2 {
        return Ok(());
    }
    let input = json!({"cursor":state.sysmon_cursor,"capacity":(room/2).min(100)}).to_string();
    let raw = powershell(include_str!("sysmon.ps1"), Some(&input)).map_err(|_| {
        "Sysmon reader unavailable. Verify that Sysmon is installed, enabled, and readable."
    })?;
    let result: Value = serde_json::from_str(&raw).map_err(|_| "Invalid Sysmon reader response")?;
    let reset = result["reset"].as_bool().unwrap_or(false);
    let after = if reset { 0 } else { state.sysmon_cursor };
    let records = result["records"]
        .as_array()
        .ok_or("Missing Sysmon records")?;
    let (cursor, events) = shield_desktop::sysmon::parse(records, after)?;
    if events.len() > room {
        return Err("Sysmon batch exceeds local evidence capacity".into());
    }
    state.queue.extend(events);
    state.sysmon_cursor = cursor;
    if reset {
        eprintln!("Sysmon event log was reset. Continuing from the available five-minute window.");
    }
    Ok(())
}
fn collect_connections(state: &mut State) -> Result<(), String> {
    let raw=powershell("$ErrorActionPreference='Stop'; @{at=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');connections=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object OwningProcess,LocalPort,RemoteAddress,RemotePort)}|ConvertTo-Json -Depth 4 -Compress",None).map_err(str::to_owned)?;
    let snapshot: Value =
        serde_json::from_str(&raw).map_err(|_| "Cannot parse Windows connection snapshot")?;
    let mut current = std::collections::BTreeSet::new();
    for c in snapshot["connections"]
        .as_array()
        .ok_or("Missing network snapshot")?
    {
        let Some(ip) = c["RemoteAddress"]
            .as_str()
            .and_then(|v| v.parse::<std::net::IpAddr>().ok())
        else {
            continue;
        };
        let (Some(pid), Some(local), Some(remote)) = (
            c["OwningProcess"].as_u64(),
            c["LocalPort"].as_u64(),
            c["RemotePort"].as_u64(),
        ) else {
            continue;
        };
        let key = format!("{pid}:{local}:{ip}:{remote}");
        if !state.connections.contains(&key) && state.queue.len() < 1000 {
            state.queue.push(event("network_connection",json!({"pid":pid,"local_port":local,"remote_ip":ip.to_string(),"remote_port":remote,"observed_at":snapshot["at"]})));
        }
        current.insert(key);
    }
    state.connections = current;
    Ok(())
}
struct Windows {
    response: bool,
    isolation: bool,
    control: Vec<Ipv4Addr>,
}
impl Executor for Windows {
    fn execute(&mut self, action: &Action) -> Result<&'static str, &'static str> {
        match action {
            Action::Scan => Ok("snapshot_collected"),
            Action::Lock if self.response => {
                let status = Command::new("rundll32.exe")
                    .args(["user32.dll,LockWorkStation"])
                    .status()
                    .map_err(|_| "lock_failed")?;
                if status.success() {
                    Ok("lock_requested")
                } else {
                    Err("lock_failed")
                }
            }
            Action::Scream if self.response => {
                powershell("[Console]::Beep(1000,1500)", None)?;
                Ok("alarm_requested")
            }
            Action::Release if self.isolation => {
                powershell(include_str!("release.ps1"), None)?;
                Ok("isolation_released")
            }
            Action::Isolate if self.isolation => {
                let ranges = blocked_ipv4(&self.control);
                let allowed = ranges
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(",");
                let script = include_str!("isolate.ps1").replace("__BLOCKED_IPV4__", &allowed);
                powershell(&script, None)?;
                Ok("isolation_enabled")
            }
            _ => Err("unsupported"),
        }
    }
}
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("dry-run") {
        println!("Basyrix Shield: dry run. No host operations or network requests.");
        for action in [
            Action::Scan,
            Action::Lock,
            Action::Scream,
            Action::Isolate,
            Action::Release,
        ] {
            println!("{action:?}: {:?}", shield_desktop::DryRun.execute(&action));
        }
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("browser-setup") {
        return browser_setup::setup(&args[1..]);
    }
    if !cfg!(windows) {
        return Err(
            "This build supports live operation on Windows only. Use dry-run for validation."
                .into(),
        );
    }
    let dir = folder()?;
    if args.first().map(String::as_str) == Some("enroll") {
        println!("Enroll only a Windows device you own or are authorized to manage. Shield remains visible while it runs.");
        let secret = rpassword::prompt_password("Device token (not displayed): ")
            .map_err(|_| "Cannot read device token")?;
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid device token".into());
        }
        let (client, _) = client()?;
        post(
            &client,
            &secret,
            "/agent/checkin",
            &json!({"version":env!("CARGO_PKG_VERSION"),"capabilities":["scan"]}),
        )?;
        let encrypted=powershell("Add-Type -AssemblyName System.Security; $s=[Console]::In.ReadToEnd(); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($s),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser))",Some(&secret)).map_err(str::to_owned)?;
        fs::write(dir.join("device.dpapi"), encrypted.trim())
            .map_err(|_| "Cannot save encrypted credential")?;
        println!("Enrolled. Run shield-desktop run to start read-only monitoring.");
        return Ok(());
    }
    if args.first().map(String::as_str) != Some("run") {
        return Err(
            "Usage: shield-desktop enroll | run [--sysmon] [--allow-response] [--allow-isolation] | browser-setup <official-release-manifest.json> | dry-run"
                .into(),
        );
    }
    let sysmon = args.iter().any(|s| s == "--sysmon");
    let response = args.iter().any(|s| s == "--allow-response");
    let isolation = args.iter().any(|s| s == "--allow-isolation");
    if args
        .iter()
        .skip(1)
        .any(|s| !["--allow-response", "--allow-isolation", "--sysmon"].contains(&s.as_str()))
    {
        return Err("Unknown run option".into());
    }
    if isolation {
        powershell("$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 1}",None).map_err(|_|"Isolation requires an elevated administrator console")?;
    }
    let secret = token(&dir)?;
    let (client, ips) = client()?;
    let mut executor = Windows {
        response,
        isolation,
        control: ips,
    };
    let state_path = dir.join("state.json");
    let mut state = load(&state_path)?;
    let mut caps = vec!["scan"];
    if response {
        caps.extend(["lock", "scream"]);
    }
    if isolation {
        caps.extend(["isolate", "release"]);
    }
    println!("Basyrix Shield is monitoring this device. Capabilities: {}. Close this console to stop. No remote shell, file collection or location tracking.",caps.join(", "));
    loop {
        let mut telemetry_ok = false;
        if sysmon && state.queue.len() < 800 {
            match collect_sysmon(&mut state) {
                Ok(()) => telemetry_ok = true,
                Err(error) => eprintln!("{error}"),
            }
        }
        if !sysmon && state.queue.len() < 800 {
            match collect(&state.processes) {
                Ok((processes, events)) => {
                    telemetry_ok = true;
                    state.processes = processes;
                    let room = 1000_usize.saturating_sub(state.queue.len());
                    state.queue.extend(events.into_iter().take(room));
                }
                Err(error) => eprintln!("{error}"),
            }
        }
        if !sysmon && state.queue.len() < 800 {
            if let Err(error) = collect_connections(&mut state) {
                eprintln!("{error}");
            }
        }
        let health = if telemetry_ok { "online" } else { "degraded" };
        if state.telemetry_health != health && state.queue.len() < 1000 {
            state
                .queue
                .push(event("agent_health", json!({"state":health})));
            state.telemetry_health = health.into();
        }
        save(&state_path, &state)?;
        match post(
            &client,
            &secret,
            "/agent/checkin",
            &json!({"version":env!("CARGO_PKG_VERSION"),"capabilities":caps}),
        ) {
            Ok(check) => {
                for command in check["commands"].as_array().unwrap_or(&Vec::new()) {
                    let id = command["id"].as_str().unwrap_or("");
                    let Some(action) = command["kind"].as_str().and_then(Action::parse) else {
                        continue;
                    };
                    // Expiry is parsed by Windows' DateTimeOffset, never used as executable text.
                    let expiry = command["expires_at"].as_str().unwrap_or("");
                    if !expiry
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b"-:.TZ".contains(&b))
                        || expiry.len() > 32
                    {
                        continue;
                    }
                    let expiry = powershell(
                        &format!("[DateTimeOffset]::Parse('{expiry}').ToUnixTimeMilliseconds()"),
                        None,
                    )
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                    let command_now = now();
                    if uuid::Uuid::parse_str(id).is_err()
                        || state.seen_commands.iter().any(|s| s == id)
                        || expiry.is_none_or(|e| e <= command_now || e - command_now > 600000)
                    {
                        continue;
                    }
                    state.seen_commands.push(id.to_owned());
                    if state.seen_commands.len() > 4096 {
                        state.seen_commands.drain(..2048);
                    }
                    // Persist the claim BEFORE any privileged side effect. A restart never replays it.
                    save(&state_path, &state)?;
                    println!(
                        "Command {} from {}: {:?}",
                        id,
                        command["issued_by"].as_str().unwrap_or("owner"),
                        action
                    );
                    let result = if action == Action::Scan {
                        match collect(&state.processes) {
                            Ok((processes, events)) => {
                                state.processes = processes;
                                let room = 1000_usize.saturating_sub(state.queue.len());
                                state.queue.extend(events.into_iter().take(room));
                                Ok("snapshot_collected")
                            }
                            Err(_) => Err("snapshot_failed"),
                        }
                    } else {
                        executor.execute(&action)
                    };
                    // Confirm the control channel survived isolation; if not, remove only Shield's rules.
                    let reachable = action != Action::Isolate
                        || result.is_err()
                        || client
                            .get(format!("{API}/health"))
                            .send()
                            .is_ok_and(|r| r.status().is_success());
                    let result = if !reachable {
                        let _ = executor.execute(&Action::Release);
                        Err("control_channel_failed_rolled_back")
                    } else {
                        result
                    };
                    let (status, code) = match result {
                        Ok(c) => ("succeeded", c),
                        Err("unsupported") => ("unsupported", "unsupported"),
                        Err(c) => ("failed", c),
                    };
                    state
                        .pending_results
                        .push(json!({"command_id":id,"status":status,"code":code}));
                    save(&state_path, &state)?;
                }
                let results = std::mem::take(&mut state.pending_results);
                for result in results {
                    if post(&client, &secret, "/agent/result", &result).is_err() {
                        state.pending_results.push(result);
                    }
                }
                if state.pending_results.len() > 100 {
                    state
                        .pending_results
                        .drain(..state.pending_results.len() - 100);
                }
                if !state.queue.is_empty() {
                    let count = state.queue.len().min(100);
                    if post(
                        &client,
                        &secret,
                        "/agent/events",
                        &json!({"events":&state.queue[..count]}),
                    )
                    .is_ok()
                    {
                        state.queue.drain(..count);
                    }
                }
                save(&state_path, &state)?;
                println!(
                    "Connected. Queued evidence: {}. Queued results: {}.",
                    state.queue.len(),
                    state.pending_results.len()
                );
            }
            Err(error) => eprintln!("{error}"),
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("Shield: {error}");
        std::process::exit(1);
    }
}
