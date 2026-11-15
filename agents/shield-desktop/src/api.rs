//! The agent's side of `/spyshield/agent/*`: HTTP over TLS, authenticated by the device token only.

use serde_json::{json, Value};

/// Production. A different base is for staging and tests.
pub const DEFAULT_BASE: &str = "https://spyshield.basyrix.com";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub id: String,
    pub kind: String,
    /// How the command appears on the device: "the device owner", the organisation's IT, or a
    /// family member's name. The backend chooses it; the agent shows it as given.
    pub issued_by: String,
    pub message: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Checkin {
    pub poll_seconds: f64,
    pub lost: bool,
    pub commands: Vec<Command>,
}

/// What the check-in loop needs from the backend. A trait so the loop can be tested without a
/// network.
pub trait Api {
    fn checkin(&self, body: &Value) -> Result<Checkin, String>;
    fn result(&self, command_id: &str, body: &Value) -> Result<(), String>;
}

/// The real backend over HTTPS.
pub struct Http {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl Http {
    pub fn new(base: &str, token: &str) -> Http {
        let config = ureq::Agent::config_builder().http_status_as_error(false).build();
        Http { base: base.trim_end_matches('/').to_owned(), token: token.to_owned(), agent: ureq::Agent::new_with_config(config) }
    }

    fn post(&self, path: &str, body: &Value) -> Result<(u16, Value), String> {
        let url = format!("{}/spyshield/agent/{path}", self.base);
        let mut response = self
            .agent
            .post(&url)
            .header("x-shield-device", &self.token)
            .send_json(body)
            .map_err(|error| format!("could not reach Basyrix Shield: {error}"))?;
        let status = response.status().as_u16();
        let value = response.body_mut().read_json::<Value>().unwrap_or(Value::Null);
        Ok((status, value))
    }
}

/// The `detail` the backend gave with an error, or the status.
fn refusal(status: u16, value: &Value) -> String {
    value.get("detail").and_then(Value::as_str).map_or_else(|| format!("HTTP {status}"), str::to_owned)
}

impl Api for Http {
    fn checkin(&self, body: &Value) -> Result<Checkin, String> {
        let (status, value) = self.post("checkin", body)?;
        if status != 200 {
            return Err(refusal(status, &value));
        }
        let commands = value["commands"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|c| {
                        Some(Command {
                            id: c["id"].as_str()?.to_owned(),
                            kind: c["kind"].as_str()?.to_owned(),
                            issued_by: c["issued_by"].as_str().unwrap_or("the device owner").to_owned(),
                            message: c["message"].as_str().map(str::to_owned),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Checkin {
            poll_seconds: value["poll_seconds"].as_f64().unwrap_or(900.0),
            lost: value["lost"].as_bool().unwrap_or(false),
            commands,
        })
    }

    fn result(&self, command_id: &str, body: &Value) -> Result<(), String> {
        let (status, value) = self.post(&format!("commands/{command_id}/result"), body)?;
        if status == 200 {
            Ok(())
        } else {
            Err(refusal(status, &value))
        }
    }
}

/// Company enrolment, with the organisation's enrollment code. Returns `(device id, token, organisation,
/// notice)`. The person at the machine has already accepted the notice; `notice_accepted` says so.
pub fn enrol(base: &str, code: &str, name: &str, platform: &str) -> Result<(String, String, String, String), String> {
    let url = format!("{}/spyshield/agent/enroll", base.trim_end_matches('/'));
    let config = ureq::Agent::config_builder().http_status_as_error(false).build();
    let agent = ureq::Agent::new_with_config(config);
    let body = json!({ "name": name, "platform": platform, "notice_accepted": true });
    let mut response = agent
        .post(&url)
        .header("x-spyshield-enrollment", code)
        .send_json(&body)
        .map_err(|error| format!("could not reach Basyrix Shield: {error}"))?;
    let status = response.status().as_u16();
    let value = response.body_mut().read_json::<Value>().unwrap_or(Value::Null);
    if status != 201 {
        return Err(refusal(status, &value));
    }
    Ok((
        value["id"].as_str().unwrap_or_default().to_owned(),
        value["token"].as_str().unwrap_or_default().to_owned(),
        value["organisation"].as_str().unwrap_or_default().to_owned(),
        value["notice"].as_str().unwrap_or_default().to_owned(),
    ))
}

/// The device removes itself. The backend records it in the owner's log.
pub fn uninstall(base: &str, token: &str) -> Result<(), String> {
    let http = Http::new(base, token);
    let (status, value) = http.post("uninstall", &json!({}))?;
    if status == 200 {
        Ok(())
    } else {
        Err(refusal(status, &value))
    }
}
