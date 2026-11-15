//! Shield endpoint agents and EDR (docs/shield-edr.md) on the host: the device registry, the agent
//! channel, commands and the safeguards, over a real SQLite. Nothing here touches a real device;
//! agents are played by requests with a device token.

use basyrix_auth::testing::row;
use basyrix_auth::TokenEnv;
use basyrix_http::{Db, Fault};
use pollster::block_on;
use serde_json::{json, Value};
use spyshield_api::js::Net;
use spyshield_api::routes::{handle, run_after, Body, Request, Served, Service};
use spyshield_api::testing::{session_cookie, TestHost};

const SECRET: &str = "test-signing-secret-at-least-32-chars-long";
const BUSINESS_KEY: &str = "business-key";
const MINUTE: f64 = 60_000.0;
const HOUR: f64 = 60.0 * MINUTE;
const T0: f64 = 1_800_000_000_000.0;
const PASSWORD: &str = "correct horse battery staple";

struct TextBody(String);

impl Body for TextBody {
    async fn text(&mut self) -> Result<String, Fault> {
        Ok(self.0.clone())
    }
}

struct Harness {
    host: TestHost,
}

impl Harness {
    fn new() -> Self {
        let mut host =
            TestHost { token_env: TokenEnv { jwt_signing_secret: Some(SECRET.into()), ..Default::default() }, ..Default::default() };
        host.js.pinned.set(Some(T0));
        host.auth_db.api_key(BUSINESS_KEY, "business", "tenant-a", &["customer"], None, None);
        Harness { host }
    }

    fn advance(&self, ms: f64) {
        self.host.js.pinned.set(Some(self.host.js.pinned.get().unwrap() + ms));
    }

    /// A signed-in person, in `tenant` (their personal tenant when `None`), with a password and
    /// optionally an authenticator secret.
    fn sign_in(&mut self, user: &str, roles: &[&str], tenant: Option<&str>, mfa: Option<&str>) -> String {
        let sid = format!("sid-{user}");
        let tenant = tenant.map_or_else(|| format!("personal:{user}"), str::to_owned);
        // 1,000 iterations in one round: the chained format is the same as production's 600,000.
        let salt = [7u8; 16];
        let bits = block_on(self.host.net.pbkdf2_sha256(PASSWORD.as_bytes(), &salt, 1000)).unwrap();
        let hash = format!("pbkdf2:1000:{}:{}", hex(&salt), hex(&bits));
        self.host.auth_db.users.push(row(&[
            ("id", user.into()),
            ("tenant_id", tenant.clone().into()),
            ("roles", Value::String(json!(roles).to_string())),
            ("status", "active".into()),
            ("password_hash", hash.into()),
            ("mfa_secret", mfa.map_or(Value::Null, Value::from)),
            ("mfa_enabled_at", mfa.map_or(Value::Null, |_| "2026-01-01T00:00:00.000Z".into())),
        ]));
        self.host.auth_db.sessions.push(row(&[
            ("id", sid.clone().into()),
            ("user_id", user.into()),
            ("tenant_id", tenant.clone().into()),
            ("roles", Value::String(json!(roles).to_string())),
            ("expires_at", "2099-01-01T00:00:00.000Z".into()),
            ("revoked_at", Value::Null),
            ("signed_token", Value::Null),
        ]));
        let claims = json!({ "sub": user, "tenant_id": tenant, "roles": roles, "sid": sid, "exp": 4_070_908_800_u64 });
        format!("session={}", session_cookie(SECRET, &claims.to_string()))
    }

    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Served {
        let url = format!("https://spyshield.test{path}");
        let header = |name: &str| headers.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned());
        let request = Request { method, url: &url, header: &header, country: Some("GB") };
        let mut served = block_on(handle(&self.host, Service::Consumer, &request, &mut TextBody(body.to_owned())));
        block_on(run_after(&self.host, std::mem::take(&mut served.after)));
        served
    }

    fn as_user(&self, cookie: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        let body = if body.is_null() { String::new() } else { body.to_string() };
        parsed(&self.send(method, path, &[("cookie", cookie)], &body))
    }

    fn as_device(&self, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
        parsed(&self.send(method, &format!("/spyshield/agent/{path}"), &[("x-shield-device", token)], &body.to_string()))
    }

    fn rows(&self, sql: &str) -> Vec<Value> {
        block_on(self.host.db.all(sql, &[])).unwrap().iter().map(|row| serde_json::from_str(&row.to_json()).unwrap()).collect()
    }

    /// Registers a device for `cookie` and checks it in once with `caps`: `(device id, token)`.
    fn device(&self, cookie: &str, platform: &str, caps: &[&str]) -> (String, String) {
        let (code, made) = self.as_user(cookie, "POST", "/spyshield/devices", json!({ "name": "Ana's laptop", "platform": platform }));
        assert_eq!(code, 201, "{made}");
        let (id, token) = (made["id"].as_str().unwrap().to_owned(), made["token"].as_str().unwrap().to_owned());
        let (code, _) = self.as_device(&token, "POST", "checkin", json!({ "capabilities": caps, "agent_version": "1.0.0" }));
        assert_eq!(code, 200);
        (id, token)
    }

    fn command(&self, cookie: &str, device: &str, body: Value) -> (u16, Value) {
        self.as_user(cookie, "POST", &format!("/spyshield/devices/{device}/commands"), body)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parsed(served: &Served) -> (u16, Value) {
    assert!(served.fault.is_none(), "fault: {:?}", served.fault);
    (served.status, serde_json::from_str(&served.body).unwrap_or_else(|_| Value::String(served.body.clone())))
}

const ALL: [&str; 6] = ["locate", "scream", "lock", "isolate", "release", "scan"];

#[test]
fn registration_is_session_only_and_the_token_is_stored_hashed() {
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, None);

    assert_eq!(
        parsed(&h.send("POST", "/spyshield/devices", &[("x-api-key", BUSINESS_KEY)], r#"{"name":"x","platform":"windows"}"#)),
        (401, json!({ "detail": "sign in to manage devices (API keys cannot reach device commands)" }))
    );
    assert_eq!(h.as_user(&ana, "POST", "/spyshield/devices", json!({ "name": "x", "platform": "ios" })).0, 400);
    assert_eq!(h.as_user(&ana, "POST", "/spyshield/devices", json!({ "name": " \u{7} ", "platform": "windows" })).0, 400);

    let (id, token) = h.device(&ana, "windows", &["locate", "scream", "lock", "isolate", "release", "scan", "wipe"]);
    assert!(token.starts_with("sdt_") && token.len() > 40);
    let stored = h.rows("SELECT token_hash, capabilities_json FROM edr_devices");
    assert_ne!(stored[0]["token_hash"], json!(token));
    // An unknown capability ("wipe") is dropped: it is not a command this release has.
    assert_eq!(stored[0]["capabilities_json"], json!(r#"["locate","scream","lock","isolate","release","scan"]"#));

    let (code, list) = h.as_user(&ana, "GET", "/spyshield/devices", Value::Null);
    assert_eq!(code, 200);
    let me = &list["devices"][0];
    assert_eq!((me["id"].as_str(), me["access"].as_str(), me["ownership"].as_str()), (Some(id.as_str()), Some("owner"), Some("personal")));
    // A consumer plan: locate, scream and lock, and release (decision 5). Never isolate or scan.
    assert_eq!(me["commands_allowed"], json!(["locate", "scream", "lock", "release"]));
    assert!(list.to_string().find("sdt_").is_none(), "the token is never listed");

    // Safeguard 9: somebody else's device does not exist for you.
    let ben = h.sign_in("ben", &["spyshield"], None, None);
    assert_eq!(h.as_user(&ben, "GET", &format!("/spyshield/devices/{id}"), Value::Null), (404, json!({ "detail": "device not found" })));
    assert_eq!(h.command(&ben, &id, json!({ "kind": "locate" })).0, 404);
    assert_eq!(h.as_user(&ben, "GET", "/spyshield/devices", Value::Null).1, json!({ "devices": [] }));

    // A token can do nothing outside the agent channel, and a wrong token nothing at all.
    assert_eq!(parsed(&h.send("GET", "/spyshield/devices", &[("x-shield-device", &token)], "")).0, 401);
    assert_eq!(h.as_device("sdt_nope", "POST", "checkin", json!({})), (401, json!({ "detail": "unknown or removed device" })));
    assert_eq!(h.as_device("not-a-token", "POST", "checkin", json!({})).0, 401);
}

#[test]
fn locate_is_single_use_and_location_is_accepted_only_while_it_is_out() {
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, None);
    let (id, token) = h.device(&ana, "macos", &ALL);

    // Safeguard 5: no location outside a command or lost mode.
    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 51.5, "lon": -0.12 })).0, 409);

    let (code, cmd) = h.command(&ana, &id, json!({ "kind": "locate" }));
    assert_eq!((code, cmd["status"].as_str(), cmd["issued_by"].as_str()), (201, Some("pending"), Some("the device owner")));
    let cmd_id = cmd["id"].as_str().unwrap();

    let (_, first) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    assert_eq!(first["commands"].as_array().unwrap().len(), 1);
    assert_eq!(first["commands"][0]["kind"], "locate");
    assert_eq!(first["poll_seconds"], json!(30));
    // Single-use: a second check-in does not get it again.
    let (_, second) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    assert_eq!(second["commands"], json!([]));
    assert_eq!(second["poll_seconds"], json!(900));

    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 91, "lon": 0 })).0, 400);
    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 51.5, "lon": -0.12, "accuracy": 20, "source": "gps" })).0, 200);
    h.advance(MINUTE);
    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 51.6, "lon": -0.13, "source": "gps" })).0, 200);
    // Not lost: only the latest position is kept.
    assert_eq!(h.rows("SELECT lat FROM edr_locations"), vec![json!({ "lat": 51.6 })]);

    assert_eq!(h.as_device(&token, "POST", &format!("commands/{cmd_id}/result"), json!({ "ok": true, "detail": "located" })).0, 200);
    assert_eq!(h.as_device(&token, "POST", &format!("commands/{cmd_id}/result"), json!({ "ok": true })).0, 409);
    // Answered: the window for positions is closed again.
    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 1, "lon": 1 })).0, 409);

    let (_, detail) = h.as_user(&ana, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    assert_eq!(detail["location"]["lat"], json!(51.6));
    assert_eq!(detail["commands"][0]["status"], "done");
    assert_eq!(detail["commands"][0]["result"], json!({ "ok": true, "detail": "located" }));
}

#[test]
fn commands_expire_are_rate_limited_and_respect_plan_and_capability() {
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, None);
    let (id, token) = h.device(&ana, "windows", &["locate", "scream", "lock"]);

    assert_eq!(h.command(&ana, &id, json!({ "kind": "wipe" })).0, 400);
    assert_eq!(
        h.command(&ana, &id, json!({ "kind": "isolate" })),
        (403, json!({ "detail": "isolate is part of Basyrix Shield for business" }))
    );
    assert_eq!(h.command(&ana, &id, json!({ "kind": "scan" })).0, 403);
    assert_eq!(
        h.command(&ana, &id, json!({ "kind": "release" })),
        (409, json!({ "detail": "this device reports that it cannot release" }))
    );
    assert_eq!(h.command(&ana, &id, json!({ "kind": "locate", "message": "hi" })).0, 400);
    assert_eq!(h.command(&ana, &id, json!({ "kind": "lock", "message": "x".repeat(201) })).0, 400);

    // Safeguard 6: 3 screams per device per hour.
    for _ in 0..3 {
        assert_eq!(h.command(&ana, &id, json!({ "kind": "scream", "message": "This laptop is stolen" })).0, 201);
    }
    assert_eq!(
        h.command(&ana, &id, json!({ "kind": "scream" })),
        (429, json!({ "detail": "too many scream commands for this device this hour" }))
    );

    // Five minutes uncollected and they expire; the agent never sees them.
    h.advance(5.0 * MINUTE + 1.0);
    let (_, checkin) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ["locate", "scream", "lock"] }));
    assert_eq!(checkin["commands"], json!([]));
    assert_eq!(h.rows("SELECT DISTINCT status FROM edr_commands"), vec![json!({ "status": "expired" })]);

    h.advance(HOUR);
    let (code, lock) = h.command(&ana, &id, json!({ "kind": "lock", "message": "Call 07700 900123" }));
    assert_eq!(code, 201);
    let (_, checkin) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ["locate", "scream", "lock"] }));
    assert_eq!(checkin["commands"][0]["message"], "Call 07700 900123");
    assert_eq!(checkin["commands"][0]["issued_by"], "the device owner");
    assert_eq!(checkin["commands"][0]["id"], lock["id"]);
}

#[test]
fn family_members_get_only_what_the_owner_shares() {
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, None);
    let ben = h.sign_in("ben", &["spyshield"], None, None);
    let cy = h.sign_in("cy", &["spyshield"], None, None);
    let (_, circle) = h.as_user(&ana, "POST", "/spyshield/family/circles", json!({ "name": "Home", "display_name": "Ana" }));
    let circle = circle["id"].as_str().unwrap();
    let (_, invite) = h.as_user(&ana, "POST", &format!("/spyshield/family/circles/{circle}/invites"), Value::Null);
    let (code, _) = h.as_user(
        &ben,
        "POST",
        "/spyshield/family/invites/accept",
        json!({ "code": invite["code"], "display_name": "Ben", "consent": true }),
    );
    assert_eq!(code, 201);
    let (id, token) = h.device(&ana, "android", &ALL);

    // Only somebody in a circle with the owner, and only by the owner.
    assert_eq!(h.as_user(&ana, "PUT", &format!("/spyshield/devices/{id}/shares/cy"), json!({ "locate": true })).0, 404);
    assert_eq!(h.as_user(&ben, "PUT", &format!("/spyshield/devices/{id}/shares/ben"), json!({ "locate": true })).0, 404);
    assert_eq!(h.as_user(&ana, "PUT", &format!("/spyshield/devices/{id}/shares/ben"), json!({ "scream": true })).0, 200);

    let (_, seen) = h.as_user(&ben, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    assert_eq!((seen["access"].as_str(), &seen["commands_allowed"]), (Some("shared"), &json!(["scream"])));
    assert_eq!(seen["location"], Value::Null);
    assert!(seen.get("shares").is_none());
    assert_eq!(
        h.command(&ben, &id, json!({ "kind": "locate" })),
        (403, json!({ "detail": "the owner has not allowed you to locate this device" }))
    );
    assert_eq!(h.command(&ben, &id, json!({ "kind": "lock" })).0, 403);
    assert_eq!(h.as_user(&ben, "POST", &format!("/spyshield/devices/{id}/lost"), Value::Null).0, 403);
    assert_eq!(h.as_user(&ben, "GET", &format!("/spyshield/devices/{id}/log"), Value::Null).0, 404);
    assert_eq!(h.command(&cy, &id, json!({ "kind": "scream" })).0, 404);

    // The device shows who triggered it (safeguard 4).
    assert_eq!(h.command(&ben, &id, json!({ "kind": "scream" })).0, 201);
    h.command(&ana, &id, json!({ "kind": "locate" }));
    let (_, checkin) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    assert_eq!(checkin["commands"][0]["issued_by"], "Ben (family)");
    // Ben sees his own commands, not Ana's.
    let (_, seen) = h.as_user(&ben, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    assert_eq!(seen["commands"].as_array().unwrap().len(), 1);

    // Taking it back.
    assert_eq!(h.as_user(&ana, "PUT", &format!("/spyshield/devices/{id}/shares/ben"), json!({})).0, 200);
    assert_eq!(h.as_user(&ben, "GET", &format!("/spyshield/devices/{id}"), Value::Null).0, 404);
}

#[test]
fn lost_mode_keeps_a_day_of_positions_and_ends_only_with_step_up() {
    // RFC 6238 test secret ("12345678901234567890" in base32).
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, Some(secret));
    let (id, token) = h.device(&ana, "android", &ALL);

    assert_eq!(h.as_user(&ana, "POST", &format!("/spyshield/devices/{id}/found"), json!({})).0, 409);
    assert_eq!(
        h.as_user(&ana, "POST", &format!("/spyshield/devices/{id}/lost"), Value::Null).1,
        json!({ "lost": true, "poll_seconds": 30 })
    );
    let (_, checkin) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    assert_eq!((checkin["lost"].as_bool(), checkin["poll_seconds"].as_f64()), (Some(true), Some(30.0)));

    // Lost: positions are accepted without a locate, and 24 hours are kept.
    for i in 0..3 {
        assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 50 + i, "lon": 0 })).0, 200);
        h.advance(10.0 * HOUR);
    }
    assert_eq!(h.as_device(&token, "POST", "location", json!({ "lat": 60, "lon": 0 })).0, 200);
    let kept: Vec<f64> = h.rows("SELECT lat FROM edr_locations ORDER BY recorded_at").iter().map(|r| r["lat"].as_f64().unwrap()).collect();
    assert_eq!(kept, vec![51.0, 52.0, 60.0]);

    // A thief with the signed-in app cannot end it: password, then a fresh authenticator code.
    let found = format!("/spyshield/devices/{id}/found");
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": "guess" })), (403, json!({ "detail": "password is incorrect" })));
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": PASSWORD })).0, 401);
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": PASSWORD, "mfa_code": "000000" })).0, 401);
    let code = totp(&h, secret);
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": PASSWORD, "mfa_code": code })).1, json!({ "lost": false }));
    assert!(h.rows("SELECT * FROM edr_locations").is_empty(), "positions are deleted when lost mode ends");

    // The same code cannot be replayed, and the attempts are limited.
    h.as_user(&ana, "POST", &format!("/spyshield/devices/{id}/lost"), Value::Null);
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": PASSWORD, "mfa_code": code })).0, 401);
    assert_eq!(h.as_user(&ana, "POST", &found, json!({ "password": "x" })).0, 429);

    let (_, log) = h.as_user(&ana, "GET", &format!("/spyshield/devices/{id}/log"), Value::Null);
    assert_eq!(log["intact"], json!(true));
    let events: Vec<&str> = log["entries"].as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap()).collect();
    assert!(events.contains(&"lost_on") && events.contains(&"lost_off") && events.contains(&"found_refused"));
}

fn totp(h: &Harness, secret: &str) -> String {
    assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let counter = (h.host.js.pinned.get().unwrap() / 1000.0 / 30.0).floor() as u64;
    let mac = block_on(h.host.net.hmac_sha1(b"12345678901234567890", &counter.to_be_bytes())).unwrap();
    let offset = usize::from(mac[19] & 0x0f);
    let binary = (u32::from(mac[offset]) & 0x7f) << 24
        | u32::from(mac[offset + 1]) << 16
        | u32::from(mac[offset + 2]) << 8
        | u32::from(mac[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

#[test]
fn business_devices_enrol_with_a_notice_and_isolation_has_a_local_exit() {
    let mut h = Harness::new();
    h.host.net.secops.set(Some(200));
    let (_, enrollment) = parsed(&h.send("POST", "/spyshield/enrollments", &[("x-api-key", BUSINESS_KEY)], r#"{"label":"Northwind IT"}"#));
    let code = enrollment["code"].as_str().unwrap().to_owned();
    let enrol = |body: Value| parsed(&h.send("POST", "/spyshield/agent/enroll", &[("x-spyshield-enrollment", &code)], &body.to_string()));

    assert_eq!(
        parsed(&h.send("POST", "/spyshield/agent/enroll", &[("x-spyshield-enrollment", "wrong")], "{}")),
        (401, json!({ "detail": "unknown or revoked enrollment code" }))
    );
    assert_eq!(enrol(json!({ "name": "WS-0042", "platform": "windows" })).0, 400);
    let (status, made) = enrol(json!({ "name": "WS-0042", "platform": "windows", "notice_accepted": true }));
    assert_eq!(status, 201, "{made}");
    assert!(made["notice"].as_str().unwrap().contains("only while the device is marked lost"));
    let (id, token) = (made["id"].as_str().unwrap().to_owned(), made["token"].as_str().unwrap().to_owned());
    h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));

    let admin = h.sign_in("ida", &["tenant_admin"], Some("tenant-a"), None);
    let staff = h.sign_in("sam", &["customer"], Some("tenant-a"), None);
    let outsider = h.sign_in("oz", &["tenant_admin"], Some("tenant-b"), None);
    assert_eq!(h.as_user(&staff, "GET", &format!("/spyshield/devices/{id}"), Value::Null).0, 404);
    assert_eq!(h.as_user(&outsider, "GET", &format!("/spyshield/devices/{id}"), Value::Null).0, 404);
    let (_, list) = h.as_user(&admin, "GET", "/spyshield/devices", Value::Null);
    assert_eq!(list["devices"][0]["access"], "fleet_admin");
    assert_eq!(list["devices"][0]["commands_allowed"], json!(ALL));

    // Isolate: the admin gets a one-time release code; the device gets only a salted hash.
    let (status, iso) = h.command(&admin, &id, json!({ "kind": "isolate" }));
    assert_eq!(status, 201);
    let release_code = iso["release_code"].as_str().unwrap();
    assert_eq!(release_code.len(), 10);
    let (_, checkin) = h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    let check = &checkin["commands"][0]["release_check"];
    assert_eq!(check["offline_hours"], json!(24));
    assert!(!checkin.to_string().contains(release_code));
    let expected =
        block_on(basyrix_auth::Crypto::sha256_hex(&h.host.crypto, &format!("{}:{release_code}", check["salt"].as_str().unwrap()))).unwrap();
    assert_eq!(check["sha256"], json!(expected));
    assert_eq!(h.command(&admin, &id, json!({ "kind": "release" })), (409, json!({ "detail": "this device is not isolated" })));
    let iso_id = checkin["commands"][0]["id"].as_str().unwrap();
    h.as_device(&token, "POST", &format!("commands/{iso_id}/result"), json!({ "ok": true }));
    let (_, seen) = h.as_user(&admin, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    assert_eq!(seen["isolated"], json!(true));

    // Released locally with the code after 24 hours offline: the agent reports it at check-in.
    h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL, "isolated": false }));
    let (_, seen) = h.as_user(&admin, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    assert_eq!(seen["isolated"], json!(false));

    // The fleet sees a company device's position only while it is lost.
    h.command(&admin, &id, json!({ "kind": "locate" }));
    h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    h.as_device(&token, "POST", "location", json!({ "lat": 40.7, "lon": -74.0, "source": "ip" }));
    assert_eq!(h.as_user(&admin, "GET", &format!("/spyshield/devices/{id}"), Value::Null).1["location"], Value::Null);
    h.as_user(&admin, "POST", &format!("/spyshield/devices/{id}/lost"), Value::Null);
    assert_eq!(h.as_user(&admin, "GET", &format!("/spyshield/devices/{id}"), Value::Null).1["location"]["lat"], json!(40.7));

    // Scan: what the agent collected is matched like any scan, and a detection reaches SecOps.
    let (_, scan) = h.command(&admin, &id, json!({ "kind": "scan" }));
    h.as_device(&token, "POST", "checkin", json!({ "capabilities": ALL }));
    let artifacts = json!({ "artifacts": { "domains": ["weather4free.com"], "processes": [{ "name": "svchost.exe" }] } });
    let path = format!("commands/{}/result", scan["id"].as_str().unwrap());
    assert_eq!(h.as_device(&token, "POST", &path, json!({ "ok": true, "scan": artifacts })).0, 200);
    let (_, seen) = h.as_user(&admin, "GET", &format!("/spyshield/devices/{id}"), Value::Null);
    let result = &seen["commands"][0]["result"]["scan"];
    assert_eq!(result["verdict"], "compromised", "{seen}");
    assert_eq!(h.host.net.secops_sent.borrow().len(), 1);
    assert_eq!(h.rows("SELECT platform, subject FROM scans"), vec![json!({ "platform": "windows", "subject": format!("device:{id}") })]);
}

#[test]
fn uninstall_and_account_deletion_remove_devices_and_the_log_is_tamper_evident() {
    let mut h = Harness::new();
    let ana = h.sign_in("ana", &["spyshield"], None, None);
    let (id, token) = h.device(&ana, "linux", &ALL);
    let (other, _) = h.device(&ana, "windows", &ALL);
    h.command(&ana, &id, json!({ "kind": "scream" }));

    let (_, log) = h.as_user(&ana, "GET", &format!("/spyshield/devices/{id}/log"), Value::Null);
    assert_eq!(log["intact"], json!(true));
    block_on(h.host.db.run("UPDATE edr_command_log SET detail = 'edited' WHERE event = 'command_issued'", &[])).unwrap();
    let (_, log) = h.as_user(&ana, "GET", &format!("/spyshield/devices/{id}/log"), Value::Null);
    assert_eq!(log["intact"], json!(false));

    // Uninstalled on the device: the token dies and it shows in the owner's log (safeguard 2).
    assert_eq!(h.as_device(&token, "POST", "uninstall", json!({})).0, 200);
    assert_eq!(h.as_device(&token, "POST", "checkin", json!({})).0, 401);
    assert_eq!(h.as_user(&ana, "GET", &format!("/spyshield/devices/{id}"), Value::Null).0, 404);
    assert_eq!(h.rows("SELECT status FROM edr_commands"), vec![json!({ "status": "cancelled" })]);

    // Account deletion (safeguard 10); the response keeps its existing shape.
    let (code, deleted) = h.as_user(&ana, "POST", "/spyshield/account/delete", Value::Null);
    assert_eq!(code, 200);
    assert_eq!(deleted, json!({ "deleted": { "scans": 0, "alerts": 0, "circles_left": 0 } }));
    for table in ["edr_devices", "edr_commands", "edr_command_log", "edr_locations"] {
        assert!(h.rows(&format!("SELECT * FROM {table}")).is_empty(), "{table} after deleting {other}");
    }
}

/// A hash in auth-api's format above 100,000 iterations, so it is chained in two rounds. Written by
/// the `deriveBits` of services/shared/auth/crypto.ts under Node's Web Crypto.
const CHAINED: &str = "pbkdf2:150000:09090909090909090909090909090909:8eb0bf409a67b96c8b9fcd8b60fbdb600bed2d4e99bc9656d61a2fbe07155222";

#[test]
fn step_up_matches_auth_api_hashes_and_rfc_6238() {
    let h = Harness::new();
    assert!(block_on(spyshield_api::edr::verify_password(&h.host, PASSWORD, CHAINED)).unwrap());
    assert!(!block_on(spyshield_api::edr::verify_password(&h.host, "wrong", CHAINED)).unwrap());
    assert!(!block_on(spyshield_api::edr::verify_password(&h.host, PASSWORD, "sha256:abc")).unwrap());
    assert!(!block_on(spyshield_api::edr::verify_password(&h.host, PASSWORD, "pbkdf2:99999999:00:00")).unwrap());
    // RFC 6238 appendix B, SHA-1, T = 59 s: 94287082, of which the last six digits.
    h.host.js.pinned.set(Some(59_000.0));
    assert_eq!(totp(&h, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "287082");
}
