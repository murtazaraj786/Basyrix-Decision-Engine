//! Vendor field adapters for push ingestion, not live vendor API connectors.
use basyrix_http::{Bind, Runtime};
use serde_json::{Map, Value};

pub struct Record {
    pub external_id: Option<String>,
    pub time: i64,
    pub record_type: String,
    pub computer: String,
    pub account: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub title: String,
    pub severity: String,
    pub message: String,
    pub data: String,
    pub alert: bool,
}
fn get(v: &Value, paths: &[&str], max: usize) -> String {
    paths
        .iter()
        .find_map(|path| {
            let mut found = v;
            for part in path.split('.') {
                found = found.get(part)?;
            }
            let s = match found {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return None,
            };
            Some(s.chars().filter(|c| !c.is_control()).take(max).collect())
        })
        .unwrap_or_default()
}
/// Redact explicit secret/content fields recursively. Free-text log content is still sensitive
/// and must be minimized upstream. The UI treats every field as untrusted text.
fn redact(v: &Value, depth: usize) -> Value {
    if depth > 12 {
        return Value::String("[depth limit]".into());
    }
    match v {
        Value::Object(o) => {
            let mut result = Map::new();
            for (key, value) in o.iter().take(200) {
                let name = key.to_ascii_lowercase().replace(['_', '-'], "");
                result.insert(
                    key.clone(),
                    if [
                        "password",
                        "authorization",
                        "cookie",
                        "setcookie",
                        "token",
                        "apikey",
                        "accesstoken",
                        "refreshtoken",
                        "clientsecret",
                        "privatekey",
                        "prompt",
                        "completion",
                        "filecontent",
                    ]
                    .contains(&name.as_str())
                    {
                        Value::String("[redacted]".into())
                    } else {
                        redact(value, depth + 1)
                    },
                );
            }
            Value::Object(result)
        }
        Value::Array(a) => Value::Array(a.iter().take(200).map(|v| redact(v, depth + 1)).collect()),
        Value::String(s) => Value::String(s.chars().take(8192).collect()),
        _ => v.clone(),
    }
}
fn external_id(v: &Value) -> Result<Option<String>, String> {
    for path in ["id", "SystemAlertId", "AlertId", "_id", "_ItemId", "event.id"] {
        let mut found = Some(v);
        for part in path.split('.') {
            found = found.and_then(|v| v.get(part));
        }
        let id = match found {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => continue,
        };
        if id.is_empty() {
            continue;
        }
        if id.len() > 128 || id.chars().any(char::is_control) {
            return Err("Source event ids must be at most 128 bytes without control characters".into());
        }
        return Ok(Some(id));
    }
    Ok(None)
}
fn computer(source: &str, event: &Value) -> String {
    let top_level = get(event, &["Computer", "DeviceName", "host.name", "host", "deviceDnsName", "computer"], 128);
    if !top_level.is_empty() || source != "defender" {
        return top_level;
    }
    // Graph alerts_v2 can implicate several machines. A single Computer column can
    // represent one unambiguous DNS name. The complete evidence stays in sanitized RawData.
    let mut names = event["evidence"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["@odata.type"] == "#microsoft.graph.security.deviceEvidence")
        .map(|item| get(item, &["deviceDnsName"], 128))
        .filter(|name| !name.is_empty());
    let first = names.next().unwrap_or_default();
    if names.all(|name| first.eq_ignore_ascii_case(&name)) {
        first
    } else {
        String::new()
    }
}
pub fn record<R: Runtime>(source: &str, input: &Value, rt: &R) -> Result<Record, String> {
    if !input.is_object() || input.to_string().len() > 16384 {
        return Err("Each event must be an object of at most 16 KiB".into());
    }
    let v = if source == "splunk" {
        input.get("event").filter(|v| v.is_object()).unwrap_or(input)
    } else if source == "elastic" {
        input.get("_source").filter(|v| v.is_object()).unwrap_or(input)
    } else {
        input
    };
    let clean = redact(v, 0);
    let mut stamp = get(v, &["TimeGenerated", "@timestamp", "timestamp", "time", "createdDateTime", "createdTime"], 64);
    if stamp.is_empty() && source == "splunk" {
        stamp = get(input, &["time"], 64);
    }
    let now = rt.now_ms() as i64;
    let time = if stamp.is_empty() {
        now
    } else {
        let parsed = stamp.parse::<f64>().map(|n| if n < 1.0e12 { n * 1000.0 } else { n }).unwrap_or_else(|_| rt.parse_date(&stamp));
        if !parsed.is_finite() || parsed < (now - 30 * 86_400_000) as f64 || parsed > (now + 300_000) as f64 {
            return Err("Event timestamp must be within 30 days and no more than 5 minutes ahead".into());
        }
        parsed as i64
    };
    let id = match external_id(input)? {
        Some(id) => Some(id),
        None => external_id(v)?,
    };
    let severity = get(v, &["Severity", "severity", "AlertSeverity", "severityLevel", "event.severity"], 32).to_ascii_lowercase();
    let severity = match severity.as_str() {
        "critical" | "4" => "critical",
        "high" | "3" => "high",
        "medium" | "moderate" | "2" => "medium",
        "low" | "1" => "low",
        "" | "informational" | "info" | "0" => "informational",
        _ => return Err("Unknown severity; normalize it to informational, low, medium, high or critical".into()),
    };
    let record_type = get(v, &["RecordType", "Type", "event.kind", "type"], 64);
    let alert = source == "defender"
        || v.get("alert").and_then(Value::as_bool).unwrap_or(false)
        || record_type.eq_ignore_ascii_case("alert")
        || record_type.eq_ignore_ascii_case("signal")
        || v.get("SystemAlertId").is_some()
        || v.get("AlertId").is_some()
        || v.get("AlertName").is_some();
    Ok(Record {
        external_id: id,
        time,
        record_type: if record_type.is_empty() { "log".into() } else { record_type },
        computer: computer(source, &clean),
        account: get(&clean, &["Account", "AccountName", "UserPrincipalName", "user.name", "user", "accountName"], 128),
        source_ip: get(&clean, &["SourceIP", "source.ip", "src_ip", "IpAddress", "sourceAddress"], 64),
        destination_ip: get(&clean, &["DestinationIP", "destination.ip", "dest_ip", "destinationAddress"], 64),
        title: get(&clean, &["Title", "AlertName", "DisplayName", "title", "name", "rule.name"], 256),
        severity: severity.into(),
        message: get(&clean, &["Message", "message", "Description", "description", "summary"], 4096),
        data: clean.to_string(),
        alert,
    })
}
impl Record {
    pub fn binds(self, tenant: &str, source: &str, id: &str, ingested: i64) -> Vec<Bind> {
        vec![
            Bind::text(id),
            Bind::text(tenant),
            Bind::text(source),
            Bind::int(self.time),
            Bind::text(self.record_type),
            Bind::text(self.computer),
            Bind::text(self.account),
            Bind::text(self.source_ip),
            Bind::text(self.destination_ip),
            Bind::text(self.title),
            Bind::text(self.severity),
            Bind::text(self.message),
            Bind::text(self.data),
            Bind::int(ingested),
            Bind::int(i64::from(self.alert)),
        ]
    }
}
