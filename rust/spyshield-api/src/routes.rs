//! The HTTP surface of both Basyrix Shield Workers: a port of `services/spyshield-api/src/index.ts`,
//! `business.ts`, `shared.ts` and `services/spyshield-business-api/src/index.ts`, including what
//! Hono does around the handlers.
//!
//! The order of the steps is observable and is reproduced step for step (see `PROGRESS.md`):
//! CORS on the public routes, health, the public routes, the fleet scan (enrollment code instead
//! of an account), account auth on `/spyshield/*`, Family Shield's own gate, then the routes.

use basyrix_auth::{authenticate, require_surface_access, Action, AuthContext, Credentials, Kind, Outcome, Surface};
use basyrix_http::text::{js_length, js_trim};
use basyrix_http::{hono, Fault, Reply, Runtime};

use crate::detect::heuristics::link_heuristics;
use crate::detect::ioc::match_iocs;
use crate::detect::{detect, is_malware_only, verdict_of};
use crate::entitlements::{all_entitlements, apply_plan, entitlements, history_limit, plan_for};
use crate::family;
use crate::iocs::load_index;
use crate::js::{Host, Js};
use crate::malware::{malware_stats, match_malware, refresh_malware_feeds};
use crate::ops::{godseye, refresh_feeds, retrohunt};
use crate::outbound::{check_secops_link, send_to_secops, send_webhook, valid_webhook_url};
use crate::store::{
    allow, create_enrollment, delete_owned_scans, delete_subject_data, enrollment_by_code, enrollment_by_id, get_scan, list_alerts,
    list_enrollments, list_scans, mark_alert_read, record_delivery, revoke_enrollment, save_scan, sha256_hex, Enrollment, NewScan,
    ScanRecord, Scope,
};
use crate::text::js_prefix;
use crate::types::{Artifacts, DetectionResult, Device};
use crate::val::{obj, s, Val};
use crate::validate::parse_submission;

pub const MAX_BODY_BYTES: f64 = 4.0 * 1024.0 * 1024.0;
pub const SCANS_PER_HOUR: f64 = 30.0;
pub const TESTS_PER_HOUR: f64 = 6.0;
const LINK_CHECKS_PER_HOUR: f64 = 60.0;
const PUBLIC_ORIGINS: [&str; 2] = ["https://basyrix.com", "https://www.basyrix.com"];
const FLEET_ONLY: &str = "fleet enrollment is part of Basyrix Shield for business";

/// Which Worker is serving: they share the business routes and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// spyshield-api: public, consumer, family, business and admin routes.
    Consumer,
    /// spyshield-business-api: health, the fleet scan and the business routes.
    Business,
}

/// The request body, read only by the handlers that parse it, as `await c.req.json()` does.
#[allow(async_fn_in_trait)] // Workers are single-threaded: these futures are never sent anywhere.
pub trait Body {
    /// `request.text()`.
    async fn text(&mut self) -> Result<String, Fault>;
    /// Read at most the given number of bytes before parsing; None is too large.
    async fn bounded_text(&mut self, max: usize) -> Result<Option<String>, Fault>;
}

pub struct Request<'a> {
    /// The method exactly as sent.
    pub method: &'a str,
    /// `request.url`, exactly as the runtime reports it.
    pub url: &'a str,
    /// `request.headers.get(name)`.
    pub header: &'a dyn Fn(&str) -> Option<String>,
    /// `request.cf.country`, when it is a string.
    pub country: Option<&'a str>,
}

/// Work the TypeScript hands to `ctx.waitUntil`: it outlives the response and never fails it.
#[derive(Clone, Debug, PartialEq)]
pub enum After {
    /// Retry the durable endpoint/AI detection outbox.
    Endpoint,
    /// `forwardToSecops(env, scan)` for an enterprise account's own scan (not recorded).
    Secops(ScanRecord),
    /// A fleet device's detection: each destination's outcome is recorded.
    Fleet { enrollment: Enrollment, scan: ScanRecord },
}

/// A response, and what is left to do after it is sent.
#[derive(Debug, PartialEq)]
pub struct Served {
    pub status: u16,
    /// `None` for `c.body(null, status)`.
    pub content_type: Option<&'static str>,
    pub body: String,
    pub headers: Vec<(&'static str, String)>,
    pub after: Vec<After>,
    /// What the TypeScript app would have thrown: the caller logs it. The reply is Hono's 500.
    pub fault: Option<Fault>,
}

impl Served {
    fn of(reply: Reply) -> Served {
        Served {
            status: reply.status,
            content_type: Some(reply.content_type),
            body: reply.body,
            headers: Vec::new(),
            after: Vec::new(),
            fault: None,
        }
    }

    fn empty(status: u16) -> Served {
        Served { status, content_type: None, body: String::new(), headers: Vec::new(), after: Vec::new(), fault: None }
    }
}

fn json(status: u16, value: &Val) -> Result<Reply, Fault> {
    Ok(Reply::json(status, value.to_json()))
}

fn detail(status: u16, message: &str) -> Result<Reply, Fault> {
    Ok(Reply::detail(status, message))
}

fn is_admin(auth: &AuthContext) -> bool {
    auth.roles.iter().any(|role| role == "admin")
}

/// Consumers see their own scans; an enterprise sees its fleet. Platform admins are scoped to
/// their own tenant here too: the operator's cross-tenant window is God's Eye, which is
/// aggregate-only.
fn scope_for(auth: &AuthContext, plan: &str) -> Scope {
    Scope { tenant_id: Some(auth.tenant_id.clone()), subject: (plan != "enterprise").then(|| auth.subject.clone()) }
}

/// `view(scan, plan)`.
pub fn view(scan: &ScanRecord, plan: &str) -> Val {
    let mut out = obj([
        ("id", s(&scan.id)),
        ("created_at", s(&scan.created_at)),
        ("platform", s(&scan.platform)),
        ("source", s(&scan.source)),
        ("device", scan.device.clone()),
        ("retro_at", scan.retro_at.clone()),
    ]);
    if let Val::Obj(pairs) = apply_plan(&scan.result, plan) {
        for (key, value) in pairs {
            out.set(&key, value);
        }
    }
    out
}

fn detected(verdict: &str) -> bool {
    verdict == "compromised" || verdict == "suspicious"
}

fn truthy(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|text| !text.is_empty())
}

/// `c.req.query(name)`.
fn query<J: Js>(js: &J, url: &str, name: &str) -> Option<String> {
    let search = url.split_once('?')?.1;
    let search = search.split_once('#').map_or(search, |(before, _)| before);
    let decode = |raw: &str| if raw.contains(['%', '+']) { hono::param(js, &raw.replace('+', " ")) } else { raw.to_owned() };
    search.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(key) == name).then(|| decode(value))
    })
}

/// `await c.req.json()`; `None` when it rejects.
async fn read_json<B: Body, J: Js>(body: &mut B, js: &J) -> Option<Val> {
    let text = body.text().await.ok()?;
    Val::parse(js.json_parse(&text).ok()?.as_str())
}

/// `Number(c.req.header("content-length") ?? 0) > MAX_BODY_BYTES`.
fn too_large<J: Js>(js: &J, request: &Request<'_>) -> bool {
    (request.header)("content-length").is_some_and(|length| js.to_number(&length) > MAX_BODY_BYTES)
}

/// Serves one request for either Worker.
pub async fn handle<H: Host, B: Body>(h: &H, service: Service, request: &Request<'_>, body: &mut B) -> Served {
    let path = hono::request_path(h.js(), request.url);
    // app.use("/spyshield/public/*"): only the anonymous public routes are opened to the
    // basyrix.com home page, only for these origins, and never with credentials.
    let public = service == Service::Consumer && (path == "/spyshield/public" || path.starts_with("/spyshield/public/"));
    let allowed = if public { (request.header)("origin").filter(|origin| PUBLIC_ORIGINS.contains(&origin.as_str())) } else { None };
    if public && request.method == "OPTIONS" {
        let Some(origin) = allowed else { return Served::empty(403) };
        let mut served = Served::empty(204);
        served.headers = vec![
            ("access-control-allow-origin", origin),
            ("access-control-allow-methods", "GET, POST".to_owned()),
            ("access-control-allow-headers", "content-type".to_owned()),
            ("access-control-max-age", "86400".to_owned()),
            ("vary", "Origin".to_owned()),
        ];
        return served;
    }
    let mut after = Vec::new();
    // Only add headers if the request reached Family's own middleware. Account-auth
    // rejections happen before it in the TypeScript Worker.
    let mut family_gate = false;
    let mut served = match route(h, service, request, &path, body, &mut after, &mut family_gate).await {
        Ok(reply) => Served::of(reply),
        Err(fault) => Served { fault: Some(fault), ..Served::of(Reply::internal_error()) },
    };
    served.after = after;
    if path == "/spyshield/security/location-readiness" {
        served.headers.push(("cache-control", "private, no-store".to_owned()));
    }
    if let Some(origin) = allowed {
        served.headers.push(("access-control-allow-origin", origin));
        served.headers.push(("vary", "Origin".to_owned()));
    }
    if family_gate {
        served.headers.push(("cache-control", "no-store".to_owned()));
        served.headers.push(("x-content-type-options", "nosniff".to_owned()));
    }
    served
}

/// Runs what [`handle`] left for after the response. Nothing here can fail the request.
pub async fn run_after<H: Host>(h: &H, after: Vec<After>) {
    for work in after {
        match work {
            After::Endpoint => {
                let _ = crate::endpoint::flush(h).await;
            }
            After::Secops(scan) => {
                send_to_secops(h, &scan, "scan").await;
            }
            After::Fleet { enrollment, scan } => {
                if enrollment.forward_secops {
                    let d = send_to_secops(h, &scan, "scan").await;
                    let _ = record_delivery(h, &enrollment.id, "secops", &d, "scan").await;
                }
                if let (Some(url), Some(secret)) = (truthy(&enrollment.webhook_url), truthy(&enrollment.webhook_secret)) {
                    let payload = obj([("type", s("spyshield.scan")), ("scan", view(&scan, "enterprise"))]);
                    let d = send_webhook(h, url, secret, &payload).await;
                    let _ = record_delivery(h, &enrollment.id, "webhook", &d, "scan").await;
                }
            }
        }
    }
}

fn credentials<'a>(headers: &'a [Option<String>; 4]) -> Credentials<'a> {
    Credentials {
        cookie: headers[0].as_deref(),
        x_api_key: headers[1].as_deref(),
        authorization: headers[2].as_deref(),
        correlation_id: headers[3].as_deref(),
    }
}

async fn route<H: Host, B: Body>(
    h: &H,
    service: Service,
    request: &Request<'_>,
    path: &str,
    body: &mut B,
    after: &mut Vec<After>,
    family_gate: &mut bool,
) -> Result<Reply, Fault> {
    let js = h.js();
    let method = request.method;
    // Hono dispatches HEAD as GET and drops the body afterwards, but `c.req.method` still says
    // HEAD, so account auth asks a HEAD request for write access.
    let routed = if method == "HEAD" { "GET" } else { method };
    let header = request.header;
    let consumer = service == Service::Consumer;
    let sent = [header("cookie"), header("x-api-key"), header("authorization"), header("x-correlation-id")];

    if routed == "GET" && path == "/spyshield/health" {
        let name = if consumer { "spyshield-api" } else { "spyshield-business-api" };
        return json(200, &obj([("service", s(name)), ("status", s("ok"))]));
    }
    if consumer && routed == "GET" && path == "/spyshield/public/status" {
        let index = load_index(h).await?;
        let (total, sources) = malware_stats(h).await?;
        let plans = Val::parse(&all_entitlements()).unwrap_or(Val::Null);
        return json(
            200,
            &obj([
                ("indicators", Val::Num(index.total.to_string())),
                ("malware_indicators", total),
                ("malware_sources", sources),
                ("feeds", index.feed_summary()),
                ("plans", plans),
            ]),
        );
    }
    if consumer && routed == "POST" && path == "/spyshield/public/check-link" {
        return check_link(h, request, &sent, body).await;
    }
    if let Some(sub) = path.strip_prefix("/spyshield").filter(|sub| sub.starts_with("/agent/")) {
        let reply = crate::endpoint::agent(h, request, sub, body).await?;
        if reply.status < 300 {
            after.push(After::Endpoint);
        }
        return Ok(reply);
    }
    // Fleet devices submit with an enrollment code instead of a user session.
    if routed == "POST" && path == "/spyshield/scans" {
        if let Some(code) = header("x-spyshield-enrollment").filter(|code| !code.is_empty()) {
            return fleet_scan(h, request, &code, body, after).await;
        }
    }
    let Some(rest) = path.strip_prefix("/spyshield").filter(|rest| rest.is_empty() || rest.starts_with('/')) else {
        return Ok(Reply::not_found());
    };

    // accountAuth: everything else needs an account with the spyshield surface. OPTIONS passes.
    let auth = if method == "OPTIONS" {
        None
    } else {
        let auth = match authenticate(h.auth_db(), h.crypto(), js, h.token_env(), credentials(&sent)).await? {
            Outcome::Identity(auth) => auth,
            Outcome::Rejected(reply) => return Ok(reply),
        };
        if let Some(denied) = require_surface_access(&auth, Surface::Spyshield, if method == "GET" { Action::Read } else { Action::Write })
        {
            return Ok(denied);
        }
        Some(auth)
    };

    // Family Shield: its own gate runs for every path under it, before route matching.
    if let Some(sub) = rest.strip_prefix("/family").filter(|sub| consumer && (sub.is_empty() || sub.starts_with('/'))) {
        *family_gate = true;
        let parsed =
            if routed == "POST" && auth.as_ref().is_some_and(|auth| auth.kind == Kind::Session) { read_json(body, js).await } else { None };
        let call = family::Call {
            method: routed,
            sub,
            auth: auth.as_ref(),
            body: parsed.filter(|value| matches!(value, Val::Obj(_))).unwrap_or_else(|| Val::Obj(Vec::new())),
            limit: query(js, request.url, "limit"),
            view: query(js, request.url, "view"),
            origin: header("origin"),
            fetch_site: header("sec-fetch-site"),
        };
        return family::serve(h, &call).await;
    }
    let Some(auth) = auth else { return Ok(Reply::not_found()) };
    if rest == "/devices"
        || rest.starts_with("/devices/")
        || matches!(rest, "/security/policy" | "/security/overview" | "/security/location-readiness")
    {
        return crate::endpoint::account(h, &auth, request, rest, body).await;
    }
    let plan = plan_for(&auth.roles);
    let scope = scope_for(&auth, plan);
    let enterprise = plan == "enterprise";
    let segments: Vec<&str> = rest.strip_prefix('/').map_or_else(Vec::new, |rest| rest.split('/').collect());
    if segments.iter().any(|segment| segment.is_empty()) {
        return Ok(Reply::not_found());
    }
    let param = |raw: &str| hono::param(js, raw);

    match (routed, segments.as_slice()) {
        ("GET", ["me"]) if consumer => json(
            200,
            &obj([
                ("subject", s(&auth.subject)),
                ("tenant_id", s(&auth.tenant_id)),
                ("roles", Val::Arr(auth.roles.iter().map(s).collect())),
                ("plan", s(plan)),
                ("entitlements", Val::parse(entitlements(plan)).unwrap_or(Val::Null)),
                ("admin", Val::Bool(is_admin(&auth))),
            ]),
        ),

        ("POST", ["scans"]) if consumer => {
            if too_large(js, request) {
                return detail(413, "scan too large");
            }
            if !allow(h, &format!("scan:{}", auth.subject), SCANS_PER_HOUR, 3600.0).await? {
                return detail(429, "too many scans, try again later");
            }
            let submission = match parse_submission(&read_json(body, js).await.unwrap_or(Val::Null)) {
                Ok(submission) => submission,
                Err(message) => return detail(400, message),
            };
            let index = load_index(h).await?;
            let extra = match_malware(h, &submission.artifacts).await?;
            let result = detect(js, &submission, &index, extra);
            let scan = save_scan(
                h,
                NewScan {
                    tenant_id: &auth.tenant_id,
                    subject: &auth.subject,
                    submission: &submission,
                    result: &result,
                    country: request.country,
                    enrollment_id: None,
                },
            )
            .await?;
            if enterprise && detected(&scan.verdict) {
                after.push(After::Secops(scan.clone()));
            }
            // Family Shield: only for members who opted in to sharing device protection, and only
            // a generic "needs attention".
            family::protection_alert(h, &auth.subject, &scan.verdict).await?;
            json(200, &view(&scan, plan))
        }

        ("GET", ["scans"]) if consumer => {
            let scans = list_scans(h, &scope, history_limit(plan)).await?;
            let list = scans.iter().map(|scan| {
                // Family names are part of what Pro pays for; free history shows Pegasus only.
                let families = match (&scan.families, plan) {
                    (Val::Arr(names), "free") => Val::Arr(names.iter().filter(|name| name.as_str() == Some("Pegasus")).cloned().collect()),
                    (families, _) => families.clone(),
                };
                obj([
                    ("id", s(&scan.id)),
                    ("created_at", s(&scan.created_at)),
                    ("platform", s(&scan.platform)),
                    ("source", s(&scan.source)),
                    ("device", scan.device.clone()),
                    ("verdict", s(&scan.verdict)),
                    ("score", scan.score.clone()),
                    ("families", families),
                    ("retro_at", scan.retro_at.clone()),
                    (
                        "deletable",
                        Val::Bool(
                            auth.kind == Kind::Session
                                && scan.tenant_id == auth.tenant_id
                                && scan.subject == auth.subject
                                && scan.enrollment_id.is_none(),
                        ),
                    ),
                ])
            });
            json(200, &Val::Arr(list.collect()))
        }

        ("GET", ["scans", id]) if consumer => match get_scan(h, &param(id), &scope).await? {
            Some(scan) => json(200, &view(&scan, plan)),
            None => detail(404, "scan not found"),
        },

        ("POST", ["scans", "delete"]) | ("DELETE", ["scans", _]) if consumer => {
            let header = request.header;
            if auth.kind != Kind::Session
                || header("cookie").is_none()
                || header("authorization").is_some()
                || header("x-api-key").is_some()
                || header("x-spyshield-enrollment").is_some()
            {
                return detail(401, "personal Shield session and same-origin request required");
            }
            if header("origin").as_deref() != Some("https://spyshield.basyrix.com")
                || header("sec-fetch-site").is_some_and(|site| site != "same-origin")
            {
                return detail(403, "personal Shield session and same-origin request required");
            }
            let valid =
                |id: &str| !id.is_empty() && id.len() <= 128 && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
            if routed == "DELETE" {
                let id = param(segments[1]);
                if !valid(&id) {
                    return detail(404, "scan not found");
                }
                return if delete_owned_scans(h, &auth.tenant_id, &auth.subject, Some(&[id])).await? == 1 {
                    json(200, &obj([("deleted", Val::Bool(true))]))
                } else {
                    detail(404, "scan not found")
                };
            }
            if header("content-length").and_then(|n| n.parse::<usize>().ok()).is_some_and(|n| n > 32000) {
                return detail(413, "too many scans");
            }
            let data = match body.bounded_text(32000).await {
                Ok(Some(text)) => js.json_parse(&text).ok().and_then(|raw| Val::parse(raw.as_str())).unwrap_or(Val::Null),
                Ok(None) => return detail(413, "too many scans"),
                Err(_) => return detail(400, "invalid selection"),
            };
            let Val::Obj(ref fields) = data else {
                return detail(400, "invalid selection");
            };
            if fields.len() != 2 || data.get("confirm") != Some(&Val::Bool(true)) {
                return detail(400, "invalid selection");
            }
            let ids = if data.get("all") == Some(&Val::Bool(true)) {
                None
            } else if let Some(Val::Arr(values)) = data.get("ids") {
                let ids: Vec<String> = values.iter().filter_map(Val::as_str).map(str::to_owned).collect();
                if ids.is_empty()
                    || ids.len() > 200
                    || ids.len() != values.len()
                    || ids.iter().any(|x| !valid(x))
                    || ids.iter().collect::<std::collections::HashSet<_>>().len() != ids.len()
                {
                    return detail(400, "invalid selection");
                }
                Some(ids)
            } else {
                return detail(400, "invalid selection");
            };
            let deleted = delete_owned_scans(h, &auth.tenant_id, &auth.subject, ids.as_deref()).await?;
            if ids.as_ref().is_some_and(|ids| deleted != ids.len() as i64) {
                return detail(404, "selection unavailable; refresh history");
            }
            json(200, &obj([("deleted", Val::Num(deleted.to_string()))]))
        }

        // Deletes all of the caller's Basyrix Shield data. The web and Android apps call this,
        // then auth-api's POST /auth/account/delete, so nothing is left behind.
        ("POST", ["account", "delete"]) if consumer => {
            if auth.kind != Kind::Session {
                return detail(401, "sign in to delete your data");
            }
            let (scans, alerts) = delete_subject_data(h, &auth.subject).await?;
            let circles_left = family::delete_family_data(h, &auth.subject).await?;
            crate::endpoint::delete_owner(h, &auth.tenant_id, &auth.subject).await?;
            let count = |n: i64| Val::Num(n.to_string());
            json(
                200,
                &obj([(
                    "deleted",
                    obj([("scans", count(scans)), ("alerts", count(alerts)), ("circles_left", count(circles_left as i64))]),
                )]),
            )
        }

        ("GET", ["alerts"]) if consumer => Ok(Reply::json(200, list_alerts(h, &scope).await?)),

        ("POST", ["alerts", id, "read"]) if consumer => {
            if mark_alert_read(h, &param(id), &scope).await? {
                json(200, &obj([("read", Val::Bool(true))]))
            } else {
                detail(404, "alert not found")
            }
        }

        // ---- enterprise (business.ts) ----------------------------------------------------------
        ("GET", ["enrollments"]) => {
            if !enterprise {
                return detail(403, FLEET_ONLY);
            }
            json(200, &list_enrollments(h, Some(&auth.tenant_id)).await?)
        }

        ("POST", ["enrollments"]) => {
            if !enterprise {
                return detail(403, FLEET_ONLY);
            }
            let body = read_json(body, js).await.unwrap_or_else(|| Val::Obj(Vec::new()));
            if body.is_null() {
                return Err(Fault::new("TypeError: Cannot read properties of null (reading 'label')"));
            }
            let Some(label) = body.str_of("label").filter(|label| !js_trim(label).is_empty() && js_length(label) <= 128) else {
                return detail(400, "label is required (max 128 chars)");
            };
            let mut webhook = None;
            if let Some(raw) = body.get("webhook_url").filter(|raw| !raw.is_null() && raw.as_str() != Some("")) {
                webhook = valid_webhook_url(js, raw);
                if webhook.is_none() {
                    return detail(400, "webhook_url must be a public https URL");
                }
            }
            let forward = body.get("forward_secops") != Some(&Val::Bool(false));
            json(201, &create_enrollment(h, &auth.tenant_id, js_trim(label), webhook.as_deref(), forward, &auth.subject).await?)
        }

        ("DELETE", ["enrollments", id]) => {
            if !enterprise {
                return detail(403, FLEET_ONLY);
            }
            if revoke_enrollment(h, &param(id), Some(&auth.tenant_id)).await? {
                json(200, &obj([("revoked", Val::Bool(true))]))
            } else {
                detail(404, "enrollment not found")
            }
        }

        // Fleet admins can test an enrollment's destinations on demand. SecOps gets a link check
        // that writes nothing; the webhook gets a signed spyshield.test event. Both are recorded.
        ("POST", ["enrollments", id, "test"]) => {
            if !enterprise {
                return detail(403, FLEET_ONLY);
            }
            let found = enrollment_by_id(h, &param(id)).await?;
            let Some(enr) = found.filter(|enr| enr.tenant_id == auth.tenant_id && truthy(&enr.revoked_at).is_none()) else {
                return detail(404, "enrollment not found");
            };
            if !enr.forward_secops && truthy(&enr.webhook_url).is_none() {
                return detail(400, "this enrollment sends detections nowhere; nothing to test");
            }
            if !allow(h, &format!("test:enr:{}", enr.id), TESTS_PER_HOUR, 3600.0).await? {
                return detail(429, "too many tests for this enrollment, try again within the hour");
            }
            let mut results = Val::Obj(Vec::new());
            if enr.forward_secops {
                let d = check_secops_link(h).await;
                results.set("secops", d.to_val());
                record_delivery(h, &enr.id, "secops", &d, "test").await?;
            }
            if let (Some(url), Some(secret)) = (truthy(&enr.webhook_url), truthy(&enr.webhook_secret)) {
                let payload = obj([
                    ("type", s("spyshield.test")),
                    ("enrollment", obj([("id", s(&enr.id)), ("label", s(&enr.label))])),
                    ("sent_at", s(js.now_iso())),
                    ("note", s("Test delivery from Basyrix Shield for Business. Not a detection.")),
                ]);
                let d = send_webhook(h, url, secret, &payload).await;
                results.set("webhook", d.to_val());
                record_delivery(h, &enr.id, "webhook", &d, "test").await?;
            }
            json(200, &results)
        }

        ("GET", ["godseye"]) => {
            if !enterprise {
                return detail(403, "God's Eye is part of Basyrix Shield for business");
            }
            // Math.min(365, Math.max(1, Number(days ?? 30) || 30))
            let asked = query(js, request.url, "days").map_or(30.0, |text| js.to_number(&text));
            let days = (if asked.is_nan() || asked == 0.0 { 30.0 } else { asked }).clamp(1.0, 365.0);
            // Platform admins see the global, aggregate-only picture; a business sees its own fleet.
            let global = is_admin(&auth) && query(js, request.url, "scope").as_deref() != Some("tenant");
            json(200, &godseye(h, if global { None } else { Some(&auth.tenant_id) }, days).await?)
        }

        // ---- platform admin ------------------------------------------------------------------
        ("GET", ["feeds"]) if consumer => {
            if !is_admin(&auth) {
                return detail(403, "admin only");
            }
            let index = load_index(h).await?;
            json(
                200,
                &obj([("version", s(&index.version)), ("indicators", Val::Num(index.total.to_string())), ("feeds", index.feed_summary())]),
            )
        }

        ("POST", ["feeds", "refresh"]) if consumer => {
            if !is_admin(&auth) {
                return detail(403, "admin only");
            }
            match query(js, request.url, "feed").filter(|feed| !feed.is_empty()).as_deref() {
                Some("malware") => json(200, &refresh_malware_feeds(h).await?),
                only => json(200, &refresh_feeds(h, only).await?),
            }
        }

        ("POST", ["retrohunt"]) if consumer => {
            if !is_admin(&auth) {
                return detail(403, "admin only");
            }
            json(200, &retrohunt(h, 200).await?)
        }

        _ => Ok(Reply::not_found()),
    }
}

/// `POST /spyshield/public/check-link`.
async fn check_link<H: Host, B: Body>(h: &H, request: &Request<'_>, sent: &[Option<String>; 4], body: &mut B) -> Result<Reply, Fault> {
    let js = h.js();
    // Salted so the rate-limit table never holds a usable IP address.
    let salt = h.token_env().jwt_signing_secret.as_deref().unwrap_or("spyshield");
    let ip = (request.header)("cf-connecting-ip").unwrap_or_else(|| "unknown".to_owned());
    let client = sha256_hex(h, &format!("{salt}:{ip}")).await?;
    if !allow(h, &format!("link:{client}"), LINK_CHECKS_PER_HOUR, 3600.0).await? {
        return detail(429, "too many checks, try again later");
    }
    let body = read_json(body, js).await.unwrap_or_else(|| Val::Obj(Vec::new()));
    if body.is_null() {
        return Err(Fault::new("TypeError: Cannot read properties of null (reading 'url')"));
    }
    let parts: Vec<&str> = [body.str_of("url"), body.str_of("text")].into_iter().flatten().collect();
    let joined = parts.join(" ");
    let mut urls: Vec<String> = Vec::new();
    for url in js.find_urls(js_prefix(&joined, 10_000)) {
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    urls.truncate(50);
    if urls.is_empty() {
        return detail(400, "no link found in the text");
    }

    // Signed-in Pro users get full detail here too; everyone else gets the free view.
    let mut plan = "free";
    if sent[..3].iter().any(|value| truthy(value).is_some()) {
        if let Outcome::Identity(auth) = authenticate(h.auth_db(), h.crypto(), js, h.token_env(), credentials(sent)).await? {
            if auth.kind != Kind::Guest {
                plan = plan_for(&auth.roles);
            }
        }
    }
    let index = load_index(h).await?;
    let artifacts = Artifacts { urls: Some(urls.clone()), ..Artifacts::default() };
    let mut findings = match_iocs(js, &index, &artifacts, "ios");
    findings.extend(match_malware(h, &artifacts).await?);
    let matched: Vec<String> = findings.iter().flat_map(|f| f.evidence.iter().map(|(_, value)| value.clone())).collect();
    findings.extend(link_heuristics(js, &urls).into_iter().filter(|f| !f.evidence.iter().any(|(_, value)| matched.contains(value))));
    let verdict = verdict_of(&findings);
    let summary = match verdict {
        "compromised" if is_malware_only(&findings) => "This link is known to spread or control malware. Do not open it.",
        "compromised" => "This link belongs to known spyware infrastructure. Do not open it.",
        "suspicious" => "This link has warning signs. Don't open it on your phone.",
        _ => "This link isn't on any known spyware or malware list.",
    };
    let result = DetectionResult {
        verdict,
        score: 0,
        findings,
        summary: summary.to_owned(),
        feeds_version: index.version.clone(),
        indicators_checked: index.total,
    };
    let mut out = obj([("urls", Val::Arr(urls.iter().map(s).collect()))]);
    if let Val::Obj(pairs) = apply_plan(&result.to_val(), plan) {
        for (key, value) in pairs {
            out.set(&key, value);
        }
    }
    json(200, &out)
}

/// `POST /spyshield/scans` with an enrollment code (business.ts `fleetScan`).
async fn fleet_scan<H: Host, B: Body>(
    h: &H,
    request: &Request<'_>,
    code: &str,
    body: &mut B,
    after: &mut Vec<After>,
) -> Result<Reply, Fault> {
    let js = h.js();
    if too_large(js, request) {
        return detail(413, "scan too large");
    }
    let Some(enrollment) = enrollment_by_code(h, code).await? else {
        return detail(401, "unknown or revoked enrollment code");
    };
    if !allow(h, &format!("scan:enr:{}", enrollment.id), SCANS_PER_HOUR, 3600.0).await? {
        return detail(429, "too many scans, try again later");
    }
    let mut submission = match parse_submission(&read_json(body, js).await.unwrap_or(Val::Null)) {
        Ok(submission) => submission,
        Err(message) => return detail(400, message),
    };
    if submission.device.as_ref().and_then(|device| truthy(&device.label)).is_none() {
        submission.device = Some(Device { label: Some(enrollment.label.clone()), ..submission.device.take().unwrap_or_default() });
    }
    let index = load_index(h).await?;
    let extra = match_malware(h, &submission.artifacts).await?;
    let result = detect(js, &submission, &index, extra);
    let subject = format!("enrollment:{}", enrollment.id);
    let scan = save_scan(
        h,
        NewScan {
            tenant_id: &enrollment.tenant_id,
            subject: &subject,
            submission: &submission,
            result: &result,
            country: request.country,
            enrollment_id: Some(&enrollment.id),
        },
    )
    .await?;
    let reply = json(200, &view(&scan, "enterprise"));
    if detected(&scan.verdict) {
        after.push(After::Fleet { enrollment, scan });
    }
    reply
}
