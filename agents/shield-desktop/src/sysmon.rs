//! Optional, cursor-based Windows Sysmon reader. Raw command lines stay local and are dropped.
use crate::{detection, event, image_name};
use serde_json::{json, Value};

fn number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| value.as_str()?.parse().ok())
}
// Sysmon 13 reports the registry value as the last component of TargetObject.
// Keep both the value name and its contents on the endpoint.
fn is_logon_run_value(target: &str) -> bool {
    let target = target.to_ascii_lowercase();
    let path = if let Some(path) = target.strip_prefix(r"hklm\") {
        path
    } else if let Some((sid, path)) = target
        .strip_prefix(r"hku\")
        .and_then(|s| s.split_once('\\'))
    {
        if !sid.starts_with("s-1-") {
            return false;
        }
        path
    } else {
        return false;
    };
    let Some((key, value)) = path.rsplit_once('\\') else {
        return false;
    };
    let key = key.strip_prefix(r"software\").and_then(|s| {
        s.strip_prefix(r"wow6432node\")
            .unwrap_or(s)
            .strip_prefix(r"microsoft\windows\currentversion\")
    });
    !value.is_empty() && matches!(key, Some("run" | "runonce"))
}
pub fn parse(records: &[Value], after: u64) -> Result<(u64, Vec<Value>), String> {
    let mut cursor = after;
    let mut output = Vec::new();
    for record in records {
        let id = record["record_id"]
            .as_u64()
            .ok_or("Invalid Sysmon record id")?;
        if id <= cursor {
            continue;
        }
        let kind = record["event_id"]
            .as_u64()
            .ok_or("Invalid Sysmon event id")?;
        let data = &record["data"];
        let at = record["at"].as_str().ok_or("Missing Sysmon timestamp")?;
        if at.len() > 32 || !at.ends_with('Z') {
            return Err("Invalid Sysmon timestamp".into());
        }
        let pid = number(&data["ProcessId"]).or_else(|| number(&data["SourceProcessId"]));
        let image = image_name(
            data["Image"]
                .as_str()
                .or_else(|| data["SourceImage"].as_str())
                .unwrap_or("unknown"),
        );
        match kind {
            1 | 5 => {
                let pid = pid.ok_or("Missing process id")?;
                let ppid = number(&data["ParentProcessId"]).unwrap_or(0);
                output.push(event(
                    if kind == 1 {
                        "process_start"
                    } else {
                        "process_exit"
                    },
                    json!({"pid":pid,"ppid":ppid,"image":image,"observed_at":at}),
                ));
                if kind == 1 {
                    if let Some((rule, severity)) =
                        detection(&image, data["CommandLine"].as_str().unwrap_or(""))
                    {
                        output.push(event(
                            "detection",
                            json!({"rule_id":rule,"severity":severity,"pid":pid,"image":image,"observed_at":at}),
                        ));
                    }
                }
            }
            3 => {
                let (Some(pid), Some(local), Some(remote), Some(ip)) = (
                    pid,
                    number(&data["SourcePort"]),
                    number(&data["DestinationPort"]),
                    data["DestinationIp"]
                        .as_str()
                        .and_then(|s| s.parse::<std::net::IpAddr>().ok()),
                ) else {
                    return Err("Invalid Sysmon network record".into());
                };
                if local > 65535 || remote > 65535 {
                    return Err("Invalid Sysmon network port".into());
                }
                output.push(event("network_connection",json!({"pid":pid,"local_port":local,"remote_ip":ip.to_string(),"remote_port":remote,"observed_at":at})));
            }
            13 => {
                if data["TargetObject"]
                    .as_str()
                    .is_some_and(is_logon_run_value)
                {
                    let pid = pid.ok_or("Missing detection process id")?;
                    output.push(event(
                        "detection",
                        json!({"rule_id":"registry_run_key_set","severity":"medium","pid":pid,"image":image,"observed_at":at}),
                    ));
                }
            }
            8 | 10 | 25 => {
                let rule = match kind {
                    8 => Some(("remote_thread", "medium")),
                    25 => Some(("process_tampering", "high")),
                    10 if image_name(data["TargetImage"].as_str().unwrap_or(""))
                        .eq_ignore_ascii_case("lsass.exe")
                        && ["0x1fffff", "0x1f3fff", "0x1010"].contains(
                            &data["GrantedAccess"]
                                .as_str()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .as_str(),
                        ) =>
                    {
                        Some(("lsass_access", "high"))
                    }
                    _ => None,
                };
                if let Some((rule, severity)) = rule {
                    let pid = pid.ok_or("Missing detection process id")?;
                    output.push(event(
                        "detection",
                        json!({"rule_id":rule,"severity":severity,"pid":pid,"image":image,"observed_at":at}),
                    ));
                }
            }
            _ => return Err("Unexpected Sysmon event id".into()),
        }
        cursor = id;
    }
    Ok((cursor, output))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_lived_processes_survive_between_snapshots_without_exporting_command_lines() {
        let records = vec![
            json!({"record_id":10,"event_id":1,"at":"2026-11-16T21:00:00.000Z","data":{"ProcessId":"12","ParentProcessId":"4","Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell -enc SECRET_PAYLOAD"}}),
            json!({"record_id":11,"event_id":5,"at":"2026-11-16T21:00:00.200Z","data":{"ProcessId":"12","Image":"powershell.exe"}}),
        ];
        let (cursor, events) = parse(&records, 0).unwrap();
        assert_eq!(cursor, 11);
        assert_eq!(events.len(), 3);
        assert!(!serde_json::to_string(&events)
            .unwrap()
            .contains("SECRET_PAYLOAD"));
        assert_eq!(events[1]["metadata"]["rule_id"], "encoded_powershell");
        assert!(parse(&records, cursor).unwrap().1.is_empty());
    }
    #[test]
    fn run_key_writes_emit_only_minimized_detection_metadata() {
        let base = r"Microsoft\Windows\CurrentVersion";
        for (target, matches) in [
            (format!(r"HKLM\Software\{base}\Run\Updater"), true),
            (
                format!(r"HKU\S-1-5-21-123\Software\Wow6432Node\{base}\RUNONCE\Updater"),
                true,
            ),
            (format!(r"HKLM\Software\{base}\RunOnceElse\Updater"), false),
            (format!(r"HKLM\Software\{base}\Run\subkey\Updater"), false),
            (format!(r"HKLM\Software\{base}\Run\"), false),
            (format!(r"HKLM\Other\{base}\Run\Updater"), false),
        ] {
            let record = json!({"record_id":24,"event_id":13,"at":"2026-11-27T12:00:00Z",
                "data":{"TargetObject":target,"Details":"private data","ProcessId":"42","Image":r"C:\Tools\setup.exe"}});
            let (cursor, events) = parse(&[record], 20).unwrap();
            assert_eq!(cursor, 24);
            assert_eq!(events.len(), usize::from(matches));
            if matches {
                assert_eq!(
                    events[0]["metadata"],
                    json!({"rule_id":"registry_run_key_set","severity":"medium","pid":42,"image":"setup.exe","observed_at":"2026-11-27T12:00:00Z"})
                );
            }
        }
    }
    #[test]
    fn sysmon_network_and_memory_signals_are_minimized() {
        let records = vec![
            json!({"record_id":1,"event_id":3,"at":"2026-11-16T21:00:00.000Z","data":{"ProcessId":"9","SourcePort":"123","DestinationPort":"443","DestinationIp":"203.0.113.1","User":"private-user"}}),
            json!({"record_id":2,"event_id":10,"at":"2026-11-16T21:00:00.000Z","data":{"SourceProcessId":"9","SourceImage":"tool.exe","TargetImage":"C:\\Windows\\System32\\lsass.exe","GrantedAccess":"0x1010"}}),
        ];
        let (_, events) = parse(&records, 0).unwrap();
        assert_eq!(events[0]["metadata"]["remote_ip"], "203.0.113.1");
        assert_eq!(events[1]["metadata"]["rule_id"], "lsass_access");
        assert!(!serde_json::to_string(&events)
            .unwrap()
            .contains("private-user"));
        assert!(parse(&[json!({"record_id":3,"event_id":3,"at":"bad"})], 0).is_err());
    }
}
