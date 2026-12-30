//! Family Shield: consent-based location sharing and safety for a household. A port of
//! `services/spyshield-api/src/family.ts`, statement for statement; the safeguards it enforces are
//! listed there and in `docs/family-shield.md`.

use basyrix_auth::{AuthContext, Kind};
use basyrix_http::text::{is_js_line_terminator, is_js_whitespace, js_length, js_trim};
use basyrix_http::{hono, Bind, Db, Fault, Object, Raw, Reply, Runtime};

use crate::js::{Host, Js};
use crate::store::{allow, bind, cell, ensure_schema, sha256_hex, text};
use crate::text::js_num;
use crate::val::{obj, s, Builder, Val};

// Source-level freeze; no deployment or tenant override can activate legacy GPS.
const LEGACY_LOCATION_AUTHORITY: bool = false;
const NAME_MAX: usize = 40;
const NOTE_MAX: usize = 200;
const MEMBERS: f64 = 10.0;
const PENDING_INVITES: f64 = 10.0;
const PLACES: usize = 10;
const LOW_BATTERY: f64 = 15.0;
const HOUR: f64 = 3_600_000.0;
const DAY: f64 = 86_400_000.0;
/// No 0/O/1/I/L: read aloud or typed from a screen.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// Expire device rows and events even for circles that no one opens.
pub async fn expire_family_data<H: Host>(h: &H) -> Result<(), Fault> {
    ensure_schema(h).await?;
    let now = h.js().now_ms();
    h.db().run("DELETE FROM family_locations WHERE recorded_at < ?", &[t(h.js().iso_from_ms(now - 7.0 * DAY))]).await?;
    h.db()
        .run(
            "DELETE FROM family_place_state WHERE NOT EXISTS (SELECT 1 FROM family_locations WHERE subject = family_place_state.subject)",
            &[],
        )
        .await?;
    h.db().run("DELETE FROM family_events WHERE created_at < ?", &[t(h.js().iso_from_ms(now - 30.0 * DAY))]).await?;
    Ok(())
}

struct Member {
    id: String,
    circle_id: String,
    subject: String,
    display_name: String,
    role: String,
    sharing: bool,
    sharing_until: Option<String>,
    share_protection: bool,
}

impl Member {
    fn from_row(row: &Object) -> Member {
        let required = |name: &str| text(row, name).unwrap_or_default();
        let is_one = |name: &str| cell(row, name).as_f64() == Some(1.0);
        Member {
            id: required("id"),
            circle_id: required("circle_id"),
            subject: required("subject"),
            display_name: required("display_name"),
            role: required("role"),
            sharing: is_one("sharing"),
            sharing_until: text(row, "sharing_until"),
            share_protection: is_one("share_protection"),
        }
    }

    /// `sharingNow(m)`.
    fn sharing_now<J: Js>(&self, js: &J) -> bool {
        LEGACY_LOCATION_AUTHORITY && self.stored_sharing_now(js)
    }

    fn stored_sharing_now<J: Js>(&self, js: &J) -> bool {
        self.sharing
            && self.sharing_until.as_deref().filter(|until| !until.is_empty()).is_none_or(|until| js.parse_date(until) > js.now_ms())
    }
}

fn t(value: impl Into<String>) -> Bind {
    Bind::text(value)
}

fn null() -> Bind {
    Bind::Json(Raw::null())
}

/// `clean(v, max)`: control characters and runs of whitespace become one space.
fn clean(value: Option<&Val>, max: usize) -> Option<String> {
    let raw = value?.as_str()?;
    let mut out = String::with_capacity(raw.len());
    let mut in_space = false;
    for c in raw.chars() {
        if c <= '\u{1f}' || c == '\u{7f}' || is_js_whitespace(c) || is_js_line_terminator(c) {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    let trimmed = js_trim(&out);
    (1..=max).contains(&js_length(trimmed)).then(|| trimmed.to_owned())
}

/// `num(v, min, max)`: a finite number in range.
fn num(value: Option<&Val>, min: f64, max: f64) -> Option<f64> {
    match value {
        Some(number @ Val::Num(_)) => number.as_f64().filter(|n| n.is_finite() && *n >= min && *n <= max),
        _ => None,
    }
}

fn number(value: f64) -> Val {
    Val::Num(js_num(value))
}

/// `Math.round(value)`.
fn round(value: f64) -> f64 {
    (value + 0.5).floor()
}

fn json(status: u16, value: &Val) -> Result<Reply, Fault> {
    Ok(Reply::json(status, value.to_json()))
}

fn detail(status: u16, message: &str) -> Result<Reply, Fault> {
    Ok(Reply::detail(status, message))
}

fn count(row: Option<&Object>) -> f64 {
    row.and_then(|row| cell(row, "n").as_f64()).unwrap_or(0.0)
}

// ---- data helpers ---------------------------------------------------------------------------------

async fn membership<H: Host>(h: &H, circle_id: &str, subject: &str) -> Result<Option<Member>, Fault> {
    let row = h.db().first("SELECT * FROM family_members WHERE circle_id = ? AND subject = ?", &[t(circle_id), t(subject)]).await?;
    Ok(row.as_ref().map(Member::from_row))
}

async fn members_of<H: Host>(h: &H, circle_id: &str) -> Result<Vec<Member>, Fault> {
    let rows = h.db().all("SELECT * FROM family_members WHERE circle_id = ? ORDER BY joined_at, id", &[t(circle_id)]).await?;
    Ok(rows.iter().map(Member::from_row).collect())
}

async fn memberships<H: Host>(h: &H, subject: &str) -> Result<Vec<Member>, Fault> {
    let rows = h.db().all("SELECT * FROM family_members WHERE subject = ?", &[t(subject)]).await?;
    Ok(rows.iter().map(Member::from_row).collect())
}

async fn places_of<H: Host>(h: &H, circle_id: &str) -> Result<Vec<Object>, Fault> {
    h.db().all("SELECT * FROM family_places WHERE circle_id = ? ORDER BY created_at, id", &[t(circle_id)]).await
}

#[derive(Default)]
struct Event<'a> {
    place_id: Option<&'a str>,
    detail: Option<&'a str>,
    lat: Option<f64>,
    lon: Option<f64>,
}

async fn add_event<H: Host>(h: &H, circle_id: &str, subject: &str, who: &str, kind: &str, e: Event<'_>) -> Result<String, Fault> {
    let id = h.js().random_uuid();
    let coordinate = |value: Option<f64>| value.map_or_else(null, |n| Bind::Json(Raw::trusted(js_num(n))));
    h.db()
        .run(
            "INSERT INTO family_events (id, circle_id, subject, who, kind, place_id, detail, lat, lon, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                t(id.as_str()),
                t(circle_id),
                t(subject),
                t(who),
                t(kind),
                e.place_id.map_or_else(null, t),
                e.detail.map_or_else(null, t),
                coordinate(e.lat),
                coordinate(e.lon),
                t(h.js().now_iso()),
            ],
        )
        .await?;
    Ok(id)
}

/// A location row exists only while someone is sharing it with at least one circle.
async fn purge_location_if_unshared<H: Host>(h: &H, subject: &str) -> Result<(), Fault> {
    let rows = memberships(h, subject).await?;
    if !rows.iter().any(|m| m.stored_sharing_now(h.js())) {
        h.db().run("DELETE FROM family_locations WHERE subject = ?", &[t(subject)]).await?;
        h.db().run("DELETE FROM family_place_state WHERE subject = ?", &[t(subject)]).await?;
    }
    Ok(())
}

async fn delete_circle<H: Host>(h: &H, circle_id: &str) -> Result<(), Fault> {
    h.db()
        .run("DELETE FROM family_place_state WHERE place_id IN (SELECT id FROM family_places WHERE circle_id = ?)", &[t(circle_id)])
        .await?;
    for table in ["family_places", "family_events", "family_invites", "family_members", "family_circles"] {
        let column = if table == "family_circles" { "id" } else { "circle_id" };
        h.db().run(&format!("DELETE FROM {table} WHERE {column} = ?"), &[t(circle_id)]).await?;
    }
    Ok(())
}

/// Takes a person out of a circle and everything that depended on them being in it.
async fn remove_member<H: Host>(h: &H, m: &Member, kind: &str) -> Result<(), Fault> {
    h.db()
        .run(
            "DELETE FROM family_place_state WHERE subject = ? AND place_id IN (SELECT id FROM family_places WHERE circle_id = ?)",
            &[t(m.subject.as_str()), t(m.circle_id.as_str())],
        )
        .await?;
    h.db().run("DELETE FROM family_members WHERE id = ?", &[t(m.id.as_str())]).await?;
    let rest = members_of(h, &m.circle_id).await?;
    if rest.is_empty() {
        delete_circle(h, &m.circle_id).await?;
    } else {
        add_event(h, &m.circle_id, &m.subject, &m.display_name, kind, Event::default()).await?;
        // A circle always keeps a guardian: the longest-standing member takes over if the last one goes.
        if !rest.iter().any(|r| r.role == "guardian") {
            h.db().run("UPDATE family_members SET role = 'guardian' WHERE id = ?", &[t(rest[0].id.as_str())]).await?;
        }
    }
    purge_location_if_unshared(h, &m.subject).await
}

/// Everything Family Shield holds about one person. Returns `circles_left`.
pub async fn delete_family_data<H: Host>(h: &H, subject: &str) -> Result<usize, Fault> {
    ensure_schema(h).await?;
    let mine = memberships(h, subject).await?;
    for m in &mine {
        remove_member(h, m, "left_circle").await?;
    }
    h.db().run("DELETE FROM family_events WHERE subject = ?", &[t(subject)]).await?;
    h.db().run("DELETE FROM family_invites WHERE created_by = ?", &[t(subject)]).await?;
    h.db().run("DELETE FROM family_locations WHERE subject = ?", &[t(subject)]).await?;
    h.db().run("DELETE FROM family_place_state WHERE subject = ?", &[t(subject)]).await?;
    h.db().run("DELETE FROM rate_limits WHERE key LIKE ?", &[t(format!("family:%:{subject}"))]).await?;
    Ok(mine.len())
}

/// Called after a scan is saved. A member who opted in to sharing device protection gets one
/// generic "needs attention" event in each circle: never the verdict detail, families or evidence.
pub async fn protection_alert<H: Host>(h: &H, subject: &str, verdict: &str) -> Result<(), Fault> {
    if verdict != "compromised" && verdict != "suspicious" {
        return Ok(());
    }
    ensure_schema(h).await?;
    let rows = h.db().all("SELECT * FROM family_members WHERE subject = ? AND share_protection = 1", &[t(subject)]).await?;
    for m in rows.iter().map(Member::from_row) {
        add_event(
            h,
            &m.circle_id,
            subject,
            &m.display_name,
            "protection_alert",
            Event { detail: Some("Device needs attention"), ..Event::default() },
        )
        .await?;
    }
    Ok(())
}

// ---- routes -----------------------------------------------------------------------------------------

/// What a family handler reads off the request.
pub struct Call<'a> {
    /// The method routed on (HEAD already mapped to GET).
    pub method: &'a str,
    /// The path below `/spyshield/family`: empty, or starting with `/`.
    pub sub: &'a str,
    /// `c.get("auth")`; `None` only for OPTIONS, which account auth lets through.
    pub auth: Option<&'a AuthContext>,
    /// The body as `readBody` gives it: the parsed object, or `{}`.
    pub body: Val,
    /// `c.req.query("limit")`.
    pub limit: Option<String>,
    /// `c.req.query("view")`: native safety views omit all coordinates.
    pub view: Option<String>,
    pub origin: Option<String>,
    pub fetch_site: Option<String>,
}

enum Gate {
    Member(Member),
    Denied(Reply),
}

/// The caller's membership of `:id`, or a 404 (never 403: a non-member must not learn a circle
/// exists).
async fn require_member<H: Host>(h: &H, id: &str, subject: &str) -> Result<Gate, Fault> {
    Ok(match membership(h, id, subject).await? {
        Some(m) => Gate::Member(m),
        None => Gate::Denied(Reply::detail(404, "no such circle")),
    })
}

async fn require_guardian<H: Host>(h: &H, id: &str, subject: &str) -> Result<Gate, Fault> {
    Ok(match require_member(h, id, subject).await? {
        Gate::Member(m) if m.role != "guardian" => Gate::Denied(Reply::detail(403, "only a guardian can do this")),
        other => other,
    })
}

macro_rules! gate {
    ($gate:expr) => {
        match $gate {
            Gate::Member(m) => m,
            Gate::Denied(reply) => return Ok(reply),
        }
    };
}

async fn summary<H: Host>(h: &H, circle_id: &str, viewer: &str, safety_only: bool) -> Result<Builder, Fault> {
    let circle = h.db().first("SELECT id, name FROM family_circles WHERE id = ?", &[t(circle_id)]).await?;
    let members = members_of(h, circle_id).await?;
    let members = members.iter().map(|m| {
        obj([
            ("member_id", s(&m.id)),
            ("display_name", s(&m.display_name)),
            ("role", s(&m.role)),
            ("sharing", Val::Bool(m.sharing_now(h.js()))),
            ("is_me", Val::Bool(m.subject == viewer)),
        ])
    });
    let members = Val::Arr(members.collect());
    let places = if safety_only { Vec::new() } else { places_of(h, circle_id).await? };
    let places = places.iter().map(|p| {
        obj([
            ("id", cell(p, "id")),
            ("name", cell(p, "name")),
            ("lat", cell(p, "lat")),
            ("lon", cell(p, "lon")),
            ("radius_m", cell(p, "radius_m")),
        ])
    });
    Ok(Builder::new()
        .put("id", s(circle_id))
        .put("name", s(circle.as_ref().and_then(|c| text(c, "name")).unwrap_or_default()))
        .put("members", members)
        .put("places", Val::Arr(places.collect())))
}

/// Serves `/spyshield/family/*`: the gate, then the route.
pub async fn serve<H: Host>(h: &H, call: &Call<'_>) -> Result<Reply, Fault> {
    let js = h.js();
    // Match the TypeScript Family CSRF guard before any mutation.
    if !matches!(call.method, "GET" | "HEAD")
        && (call.origin.as_deref().is_some_and(|origin| origin != "https://spyshield.basyrix.com")
            || call.fetch_site.as_deref().is_some_and(|site| !matches!(site, "same-origin" | "none")))
    {
        return detail(403, "Family mutations must originate from Shield");
    }
    // family.use("*"): `auth.kind` on a request account auth let through unauthenticated throws.
    let auth = call.auth.ok_or_else(|| Fault::new("TypeError: Cannot read properties of undefined (reading 'kind')"))?;
    if auth.kind != Kind::Session {
        return detail(401, "sign in to use Family Shield (API keys cannot reach it)");
    }
    if auth.roles.iter().any(|role| role == "pending") {
        return detail(403, "Family Shield is available once an admin approves your account");
    }
    ensure_schema(h).await?;

    let subject = auth.subject.as_str();
    let body = &call.body;
    let safety_only = call.view.as_deref() == Some("safety");
    let now = || js.now_ms();
    let Some(rest) = call.sub.strip_prefix('/') else { return Ok(Reply::not_found()) };
    let segments: Vec<&str> = rest.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Ok(Reply::not_found());
    }
    let param = |raw: &str| hono::param(js, raw);

    match (call.method, segments.as_slice()) {
        ("POST", ["circles"]) => {
            let Some(name) = clean(body.get("name"), NAME_MAX) else {
                return detail(400, &format!("name is required (1 to {NAME_MAX} characters)"));
            };
            let display = clean(body.get("display_name"), NAME_MAX).unwrap_or_else(|| "Me".to_owned());
            let owned = h.db().first("SELECT COUNT(*) AS n FROM family_circles WHERE owner = ?", &[t(subject)]).await?;
            if count(owned.as_ref()) >= 1.0 {
                return detail(409, "you already have a family circle");
            }
            let id = js.random_uuid();
            h.db()
                .run(
                    "INSERT INTO family_circles (id, name, owner, created_at) VALUES (?, ?, ?, ?)",
                    &[t(id.as_str()), t(name.as_str()), t(subject), t(js.now_iso())],
                )
                .await?;
            let member_id = js.random_uuid();
            h.db()
                .run(
                    "INSERT INTO family_members (id, circle_id, subject, display_name, role, sharing, share_protection, joined_at) VALUES (?, ?, ?, ?, 'guardian', 0, 0, ?)",
                    &[t(member_id.as_str()), t(id.as_str()), t(subject), t(display), t(js.now_iso())],
                )
                .await?;
            json(
                201,
                &obj([
                    ("id", s(id)),
                    ("name", s(name)),
                    ("member_id", s(member_id)),
                    ("role", s("guardian")),
                    ("sharing", Val::Bool(false)),
                ]),
            )
        }

        ("GET", ["circles"]) => {
            let mut circles = Vec::new();
            for m in memberships(h, subject).await? {
                circles.push(
                    summary(h, &m.circle_id, subject, safety_only).await?.put("my_role", s(&m.role)).put("my_member_id", s(&m.id)).done(),
                );
            }
            json(200, &obj([("circles", Val::Arr(circles))]))
        }

        // The safety contract never advertises the legacy location API as native GPS.
        ("GET", ["location-capability"]) => json(200, &obj([("enabled", Val::Bool(false)), ("safetyVersion", Val::Num("1".to_owned()))])),

        // Review only: bind current membership and epoch in one statement. No grant is issued.
        ("GET" | "POST", ["circles", id, "consent-review"]) => {
            let rows = h.db().all(
                "SELECT e.epoch, m.id AS member_id, m.display_name FROM family_location_epochs e JOIN family_members caller ON caller.circle_id=e.circle_id AND caller.subject=? LEFT JOIN family_members m ON m.circle_id=e.circle_id AND m.id<>caller.id WHERE e.circle_id=? ORDER BY m.id",
                &[t(subject), t(param(id))],
            ).await?;
            let Some(first) = rows.first() else { return detail(404, "no such circle") };

            let candidates: Vec<_> = rows.iter().filter(|row| !cell(row, "member_id").is_null()).collect();
            let (key, selected): (&str, Vec<_>) = if call.method == "POST" {
                let Some(Val::Arr(ids)) = body.get("audience") else {
                    return detail(400, "explicit adult recipient review is required");
                };
                if body.get("adult_self_attested") != Some(&Val::Bool(true))
                    || ids.is_empty()
                    || ids.len() > 9
                    || ids.iter().any(|id| id.as_str().is_none())
                    || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id))
                {
                    return detail(400, "explicit adult recipient review is required");
                }
                if body.get("membership_epoch").and_then(Val::as_f64) != cell(first, "epoch").as_f64()
                    || ids.iter().any(|id| !candidates.iter().any(|row| cell(row, "member_id") == *id))
                {
                    return detail(409, "circle membership changed; review again");
                }
                ("reviewed", candidates.into_iter().filter(|row| ids.contains(&cell(row, "member_id"))).collect())
            } else {
                ("candidates", candidates)
            };
            let selected = selected
                .iter()
                .map(|row| obj([("member_id", cell(row, "member_id")), ("display_name", cell(row, "display_name"))]))
                .collect();
            json(
                200,
                &obj([
                    ("membership_epoch", cell(first, "epoch")),
                    (key, Val::Arr(selected)),
                    ("enabled", Val::Bool(false)),
                    ("requires_verified_consent", Val::Bool(true)),
                ]),
            )
        }

        ("POST", ["circles", id, "invites"]) => {
            let me = gate!(require_guardian(h, &param(id), subject).await?);
            if !allow(h, &format!("family:invite:{}", me.subject), 10.0, 3600.0).await? {
                return detail(429, "too many invites, try again later");
            }
            h.db().run("DELETE FROM family_invites WHERE expires_at < ?", &[t(js.now_iso())]).await?;
            let pending = h
                .db()
                .first("SELECT COUNT(*) AS n FROM family_invites WHERE circle_id = ? AND used_at IS NULL", &[t(me.circle_id.as_str())])
                .await?;
            let pending = count(pending.as_ref());
            let members = members_of(h, &me.circle_id).await?.len() as f64;
            if members + pending >= MEMBERS || pending >= PENDING_INVITES {
                return detail(409, "the circle is full");
            }
            let code: String = js.random_bytes(8).iter().map(|b| CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()] as char).collect();
            let expires = js.iso_from_ms(now() + 48.0 * HOUR);
            let hash = sha256_hex(h, &format!("family-invite:{code}")).await?;
            h.db()
                .run(
                    "INSERT INTO family_invites (code_hash, circle_id, created_by, expires_at) VALUES (?, ?, ?, ?)",
                    &[t(hash), t(me.circle_id.as_str()), t(me.subject.as_str()), t(expires.as_str())],
                )
                .await?;
            // The only time the code is ever shown.
            json(201, &obj([("code", s(code)), ("expires_at", s(expires))]))
        }

        ("POST", ["invites", "accept"]) => {
            // Consent is its own explicit field: a missing or false value never joins anyone.
            if body.get("consent") != Some(&Val::Bool(true)) {
                return detail(400, "joining a circle needs your explicit consent (consent: true)");
            }
            if !allow(h, &format!("family:accept:{subject}"), 10.0, 3600.0).await? {
                return detail(429, "too many attempts, try again later");
            }
            let code = body.str_of("code").map_or_else(String::new, |code| js.upper(js_trim(code)));
            let display = clean(body.get("display_name"), NAME_MAX);
            let valid_code = code.len() == 8 && code.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let Some(display) = display.filter(|_| valid_code) else {
                return detail(400, "a valid code and display_name are required");
            };
            let hash = sha256_hex(h, &format!("family-invite:{code}")).await?;
            let invite = h.db().first("SELECT * FROM family_invites WHERE code_hash = ?", &[t(hash)]).await?;
            let usable = invite.filter(|invite| {
                !cell(invite, "used_at").truthy() && js.parse_date(&text(invite, "expires_at").unwrap_or_default()) > now()
            });
            let Some(invite) = usable else { return detail(404, "that invite is not valid") };
            let circle_id = text(&invite, "circle_id").unwrap_or_default();
            if membership(h, &circle_id, subject).await?.is_some() {
                return detail(409, "you are already in this circle");
            }
            if members_of(h, &circle_id).await?.len() as f64 >= MEMBERS {
                return detail(409, "the circle is full");
            }
            // Single use, decided by the database so two simultaneous accepts cannot both win.
            let claimed = h
                .db()
                .execute(
                    "UPDATE family_invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
                    &[t(js.now_iso()), t(text(&invite, "code_hash").unwrap_or_default())],
                )
                .await?;
            if claimed == 0 {
                return detail(404, "that invite is not valid");
            }
            let member_id = js.random_uuid();
            h.db()
                .run(
                    "INSERT INTO family_members (id, circle_id, subject, display_name, role, sharing, share_protection, joined_at) VALUES (?, ?, ?, ?, 'member', 0, 0, ?)",
                    &[t(member_id.as_str()), t(circle_id.as_str()), t(subject), t(display.as_str()), t(js.now_iso())],
                )
                .await?;
            add_event(h, &circle_id, subject, &display, "joined", Event::default()).await?;
            json(
                201,
                &obj([("circle_id", s(circle_id)), ("member_id", s(member_id)), ("role", s("member")), ("sharing", Val::Bool(false))]),
            )
        }

        ("POST", ["circles", id, "me", "sharing"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            let Some(Val::Bool(enabled)) = body.get("enabled") else { return detail(400, "enabled must be true or false") };
            let mut until = None;
            if let (true, Some(duration)) = (*enabled, body.get("duration_minutes")) {
                let Some(minutes) = num(Some(duration), 1.0, 1440.0) else {
                    return detail(400, "duration_minutes must be between 1 and 1440");
                };
                until = Some(js.iso_from_ms(now() + minutes * 60_000.0));
            }
            if *enabled && !LEGACY_LOCATION_AUTHORITY {
                return detail(409, "location sharing is paused pending consent verification");
            }
            h.db()
                .run(
                    "UPDATE family_members SET sharing = ?, sharing_until = ? WHERE id = ?",
                    &[Bind::int(i64::from(*enabled)), until.as_deref().map_or_else(null, t), t(me.id.as_str())],
                )
                .await?;
            add_event(
                h,
                &me.circle_id,
                &me.subject,
                &me.display_name,
                if *enabled { "sharing_started" } else { "sharing_paused" },
                Event::default(),
            )
            .await?;
            if !enabled {
                purge_location_if_unshared(h, &me.subject).await?;
            }
            json(200, &obj([("sharing", Val::Bool(*enabled)), ("sharing_until", until.map_or(Val::Null, s))]))
        }

        ("POST", ["circles", id, "me", "protection-sharing"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            let Some(Val::Bool(enabled)) = body.get("enabled") else { return detail(400, "enabled must be true or false") };
            h.db()
                .run("UPDATE family_members SET share_protection = ? WHERE id = ?", &[Bind::int(i64::from(*enabled)), t(me.id.as_str())])
                .await?;
            json(200, &obj([("share_protection", Val::Bool(*enabled))]))
        }

        // Who can see me right now. "Am I being watched?" must always be one call away.
        ("GET", ["me", "visibility"]) => {
            let mut out = Vec::new();
            for m in memberships(h, subject).await? {
                let circle = h.db().first("SELECT name FROM family_circles WHERE id = ?", &[t(m.circle_id.as_str())]).await?;
                let sharing = m.sharing_now(js);
                let others = members_of(h, &m.circle_id).await?;
                let visible =
                    if sharing { others.iter().filter(|o| o.id != m.id).map(|o| s(&o.display_name)).collect() } else { Vec::new() };
                out.push(obj([
                    ("circle_id", s(&m.circle_id)),
                    ("circle_name", s(circle.as_ref().and_then(|c| text(c, "name")).unwrap_or_default())),
                    ("sharing", Val::Bool(sharing)),
                    ("sharing_until", if sharing { m.sharing_until.as_deref().map_or(Val::Null, s) } else { Val::Null }),
                    ("share_protection", Val::Bool(m.share_protection)),
                    ("can_see_my_location", Val::Arr(visible)),
                ]));
            }
            json(200, &obj([("circles", Val::Arr(out))]))
        }

        // Stop sharing everywhere and erase device-derived location records. Voluntary notes remain.
        ("DELETE", ["me", "location"]) => {
            let mine = memberships(h, subject).await?;
            h.db().run("UPDATE family_members SET sharing = 0, sharing_until = NULL WHERE subject = ?", &[t(subject)]).await?;
            for m in &mine {
                if m.stored_sharing_now(js) {
                    add_event(h, &m.circle_id, subject, &m.display_name, "sharing_paused", Event::default()).await?;
                }
            }
            purge_location_if_unshared(h, subject).await?;
            h.db().run("DELETE FROM family_events WHERE subject = ? AND kind IN ('arrived', 'left', 'low_battery')", &[t(subject)]).await?;
            h.db()
                .run(
                    "UPDATE family_events SET lat = NULL, lon = NULL WHERE subject = ? AND (lat IS NOT NULL OR lon IS NOT NULL)",
                    &[t(subject)],
                )
                .await?;
            json(200, &obj([("erased", Val::Bool(true))]))
        }

        ("POST", ["location"]) => {
            let lat = num(body.get("lat"), -90.0, 90.0);
            let lon = num(body.get("lon"), -180.0, 180.0);
            let accuracy = num(body.get("accuracy"), 0.0, 100_000.0);
            let battery = num(body.get("battery"), 0.0, 100.0);
            let bad_optional =
                (body.get("accuracy").is_some() && accuracy.is_none()) || (body.get("battery").is_some() && battery.is_none());
            let (Some(lat), Some(lon), false) = (lat, lon, bad_optional) else {
                return detail(400, "lat, lon (and optional accuracy, battery) must be valid numbers");
            };
            if !LEGACY_LOCATION_AUTHORITY {
                return detail(409, "location sharing is paused pending consent verification");
            }
            if !allow(h, &format!("family:loc:{subject}"), 12.0, 60.0).await? {
                return detail(429, "too many location updates");
            }
            let mine = memberships(h, subject).await?;
            let sharing: Vec<&Member> = mine.iter().filter(|m| m.sharing_now(js)).collect();
            // Not sharing with anyone: nothing is stored. The device may keep trying; the server keeps refusing.
            if sharing.is_empty() {
                purge_location_if_unshared(h, subject).await?;
                return detail(409, "you are not sharing your location with any circle");
            }
            let previous = h.db().first("SELECT * FROM family_locations WHERE subject = ?", &[t(subject)]).await?;
            let real = |value: Option<f64>| value.map_or_else(null, |n| Bind::Json(Raw::trusted(js_num(n))));
            h.db()
                .run(
                    "INSERT INTO family_locations (subject, lat, lon, accuracy, battery, recorded_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(subject) DO UPDATE SET lat = excluded.lat, lon = excluded.lon, accuracy = excluded.accuracy, battery = excluded.battery, recorded_at = excluded.recorded_at",
                    &[t(subject), real(Some(lat)), real(Some(lon)), real(accuracy), real(battery), t(js.now_iso())],
                )
                .await?;

            let mut events = 0;
            let previous_battery = previous.as_ref().and_then(|row| cell(row, "battery").as_f64());
            for m in sharing.iter() {
                for p in places_of(h, &m.circle_id).await? {
                    let place_id = text(&p, "id").unwrap_or_default();
                    let coordinate = |name: &str| cell(&p, name).as_f64().unwrap_or(f64::NAN);
                    let inside = js.haversine(lat, lon, coordinate("lat"), coordinate("lon")) <= coordinate("radius_m");
                    let was = h
                        .db()
                        .first(
                            "SELECT inside FROM family_place_state WHERE place_id = ? AND subject = ?",
                            &[t(place_id.as_str()), t(subject)],
                        )
                        .await?;
                    let was_inside = was.as_ref().and_then(|row| cell(row, "inside").as_f64()).unwrap_or(0.0);
                    if was_inside != f64::from(u8::from(inside)) {
                        let place_name = text(&p, "name");
                        let event = Event { place_id: Some(&place_id), detail: place_name.as_deref(), ..Event::default() };
                        add_event(h, &m.circle_id, subject, &m.display_name, if inside { "arrived" } else { "left" }, event).await?;
                        events += 1;
                    }
                    h.db()
                        .run(
                            "INSERT INTO family_place_state (place_id, subject, inside) VALUES (?, ?, ?) ON CONFLICT(place_id, subject) DO UPDATE SET inside = excluded.inside",
                            &[t(place_id.as_str()), t(subject), Bind::int(i64::from(inside))],
                        )
                        .await?;
                }
                // One low-battery event as the level crosses the threshold, not one per update.
                if let Some(level) =
                    battery.filter(|level| *level <= LOW_BATTERY && previous_battery.is_none_or(|before| before > LOW_BATTERY))
                {
                    let text = format!("{}%", js_num(round(level)));
                    add_event(h, &m.circle_id, subject, &m.display_name, "low_battery", Event { detail: Some(&text), ..Event::default() })
                        .await?;
                    events += 1;
                }
            }
            json(200, &obj([("shared_with", Val::Num(sharing.len().to_string())), ("events", Val::Num(events.to_string()))]))
        }

        ("GET", ["circles", id, "map"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            h.db().run("DELETE FROM family_locations WHERE recorded_at < ?", &[t(js.iso_from_ms(now() - 7.0 * DAY))]).await?;
            let mut out = Vec::new();
            for m in members_of(h, &me.circle_id).await? {
                let sharing = m.sharing_now(js);
                let base = Builder::new()
                    .put("member_id", s(&m.id))
                    .put("display_name", s(&m.display_name))
                    .put("is_me", Val::Bool(m.id == me.id))
                    .put("sharing", Val::Bool(sharing));
                if !sharing {
                    out.push(base.done());
                    continue;
                }
                let Some(loc) = h.db().first("SELECT * FROM family_locations WHERE subject = ?", &[t(m.subject.as_str())]).await? else {
                    out.push(base.put("last_seen", Val::Null).done());
                    continue;
                };
                let fresh = js.parse_date(&text(&loc, "recorded_at").unwrap_or_default()) > now() - 24.0 * HOUR;
                let mut protection = Val::Null;
                if m.share_protection {
                    let latest = h
                        .db()
                        .first("SELECT verdict FROM scans WHERE subject = ? ORDER BY created_at DESC LIMIT 1", &[t(m.subject.as_str())])
                        .await?;
                    if let Some(row) = latest {
                        let verdict = text(&row, "verdict").unwrap_or_default();
                        protection = s(if verdict == "compromised" || verdict == "suspicious" { "needs_attention" } else { "ok" });
                    }
                }
                let seen = if fresh {
                    base.put("lat", cell(&loc, "lat"))
                        .put("lon", cell(&loc, "lon"))
                        .put("accuracy", cell(&loc, "accuracy"))
                        .put("battery", cell(&loc, "battery"))
                } else {
                    // Old fixes lose their coordinates.
                    base.put("stale", Val::Bool(true))
                };
                out.push(seen.put("last_seen", cell(&loc, "recorded_at")).put("protection", protection).done());
            }
            json(200, &obj([("members", Val::Arr(out))]))
        }

        ("POST", ["circles", id, "places"]) => {
            let me = gate!(require_guardian(h, &param(id), subject).await?);
            let name = clean(body.get("name"), NAME_MAX);
            let lat = num(body.get("lat"), -90.0, 90.0);
            let lon = num(body.get("lon"), -180.0, 180.0);
            let radius = num(body.get("radius_m"), 50.0, 2000.0);
            let (Some(name), Some(lat), Some(lon), Some(radius)) = (name, lat, lon, radius) else {
                return detail(400, "name, lat, lon and radius_m (50 to 2000) are required");
            };
            if places_of(h, &me.circle_id).await?.len() >= PLACES {
                return detail(409, "too many places");
            }
            let place_id = js.random_uuid();
            let (lat, lon, radius) = (number(lat), number(lon), number(round(radius)));
            h.db()
                .run(
                    "INSERT INTO family_places (id, circle_id, name, lat, lon, radius_m, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    &[t(place_id.as_str()), t(me.circle_id.as_str()), t(name.as_str()), bind(&lat), bind(&lon), bind(&radius), t(me.subject.as_str()), t(js.now_iso())],
                )
                .await?;
            json(201, &obj([("id", s(place_id)), ("name", s(name)), ("lat", lat), ("lon", lon), ("radius_m", radius)]))
        }

        ("DELETE", ["circles", id, "places", place_id]) => {
            let me = gate!(require_guardian(h, &param(id), subject).await?);
            let place_id = param(place_id);
            h.db()
                .run(
                    "DELETE FROM family_place_state WHERE place_id = ? AND place_id IN (SELECT id FROM family_places WHERE circle_id = ?)",
                    &[t(place_id.as_str()), t(me.circle_id.as_str())],
                )
                .await?;
            let gone = h
                .db()
                .execute("DELETE FROM family_places WHERE id = ? AND circle_id = ?", &[t(place_id), t(me.circle_id.as_str())])
                .await?;
            if gone > 0 {
                json(200, &obj([("deleted", Val::Bool(true))]))
            } else {
                detail(404, "no such place")
            }
        }

        ("POST", ["circles", id, "sos"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            if !allow(h, &format!("family:sos:{}", me.subject), 3.0, 600.0).await? {
                return detail(429, "SOS already sent a moment ago");
            }
            // An SOS shares a position because the person pressed the button, even if they are not sharing.
            // A location-free native SOS must not attach explicit or previously stored coordinates.
            let use_location = LEGACY_LOCATION_AUTHORITY && body.get("include_location") != Some(&Val::Bool(false));
            let mut lat = if use_location { num(body.get("lat"), -90.0, 90.0) } else { None };
            let mut lon = if use_location { num(body.get("lon"), -180.0, 180.0) } else { None };
            if use_location && (lat.is_none() || lon.is_none()) && me.sharing_now(js) {
                let loc = h.db().first("SELECT * FROM family_locations WHERE subject = ?", &[t(me.subject.as_str())]).await?;
                if let Some(loc) = loc.filter(|loc| js.parse_date(&text(loc, "recorded_at").unwrap_or_default()) > now() - HOUR) {
                    lat = cell(&loc, "lat").as_f64();
                    lon = cell(&loc, "lon").as_f64();
                }
            }
            let note = clean(body.get("note"), NOTE_MAX);
            let event_id = add_event(
                h,
                &me.circle_id,
                &me.subject,
                &me.display_name,
                "sos",
                Event { place_id: None, detail: note.as_deref(), lat, lon },
            )
            .await?;
            json(201, &obj([("id", s(event_id)), ("shared_position", Val::Bool(lat.is_some() && lon.is_some()))]))
        }

        ("POST", ["circles", id, "checkin"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            if !allow(h, &format!("family:checkin:{}", me.subject), 20.0, 3600.0).await? {
                return detail(429, "too many check-ins");
            }
            let note = clean(body.get("note"), NOTE_MAX);
            let event_id = add_event(
                h,
                &me.circle_id,
                &me.subject,
                &me.display_name,
                "checkin",
                Event { detail: note.as_deref(), ..Event::default() },
            )
            .await?;
            json(201, &obj([("id", s(event_id))]))
        }

        ("GET", ["circles", id, "events"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            h.db()
                .run(
                    "DELETE FROM family_events WHERE circle_id = ? AND created_at < ?",
                    &[t(me.circle_id.as_str()), t(js.iso_from_ms(now() - 30.0 * DAY))],
                )
                .await?;
            // Math.min(Math.max(Number(limit ?? 50) || 50, 1), 100)
            let asked = call.limit.as_deref().map_or(50.0, |text| js.to_number(text));
            let limit = (if asked.is_nan() || asked == 0.0 { 50.0 } else { asked }).clamp(1.0, 100.0);
            let rows = h
                .db()
                .all(
                    "SELECT * FROM family_events WHERE circle_id = ? AND kind NOT IN ('arrived', 'left', 'low_battery') ORDER BY created_at DESC, id DESC LIMIT ?",
                    &[t(me.circle_id.as_str()), Bind::Json(Raw::trusted(js_num(limit)))],
                )
                .await?;
            let events = rows.iter().map(|e| {
                let sos = text(e, "kind").as_deref() == Some("sos");
                let mut out = Builder::new()
                    .put("id", cell(e, "id"))
                    .put("kind", cell(e, "kind"))
                    .put("who", cell(e, "who"))
                    .put("is_me", Val::Bool(text(e, "subject").as_deref() == Some(me.subject.as_str())))
                    .put("detail", cell(e, "detail"))
                    .put("created_at", cell(e, "created_at"));
                if LEGACY_LOCATION_AUTHORITY && !safety_only && sos && !cell(e, "lat").is_null() {
                    out = out.put("lat", cell(e, "lat")).put("lon", cell(e, "lon"));
                }
                if sos {
                    out = out.put("acknowledged", Val::Bool(!cell(e, "ack_by").is_null()));
                }
                out.done()
            });
            json(200, &obj([("events", Val::Arr(events.collect()))]))
        }

        ("POST", ["circles", id, "events", event_id, "ack"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            let done = h
                .db()
                .execute(
                    "UPDATE family_events SET ack_by = ? WHERE id = ? AND circle_id = ? AND kind = 'sos' AND ack_by IS NULL",
                    &[t(me.display_name.as_str()), t(param(event_id)), t(me.circle_id.as_str())],
                )
                .await?;
            if done > 0 {
                json(200, &obj([("acknowledged", Val::Bool(true))]))
            } else {
                detail(404, "no open SOS with that id")
            }
        }

        ("DELETE", ["circles", id, "me"]) => {
            let me = gate!(require_member(h, &param(id), subject).await?);
            remove_member(h, &me, "left_circle").await?;
            json(200, &obj([("left", Val::Bool(true))]))
        }

        ("DELETE", ["circles", id, "members", member_id]) => {
            let me = gate!(require_guardian(h, &param(id), subject).await?);
            let target = h
                .db()
                .first("SELECT * FROM family_members WHERE id = ? AND circle_id = ?", &[t(param(member_id)), t(me.circle_id.as_str())])
                .await?;
            let Some(target) = target.as_ref().map(Member::from_row) else { return detail(404, "no such member") };
            if target.id == me.id {
                return detail(400, "use leave to remove yourself");
            }
            remove_member(h, &target, "removed").await?;
            json(200, &obj([("removed", Val::Bool(true))]))
        }

        _ => Ok(Reply::not_found()),
    }
}
