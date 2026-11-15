//! Where detections go besides the user's screen: the SecOps situation queue and an enterprise's
//! own signed webhook. A port of `services/spyshield-api/src/outbound.ts`. Both are best-effort and
//! never fail the scan that triggered them.

use basyrix_http::text::js_length;
use basyrix_http::Runtime;

use crate::js::{lower, Host, Js, Net};
use crate::store::{Delivery, ScanRecord};
use crate::text::js_num;
use crate::val::{obj, s, Val};

fn top_severity(scan: &ScanRecord) -> &str {
    scan.result.arr_of("findings").first().and_then(|f| f.str_of("severity")).unwrap_or("info")
}

/// `secopsEvent(scan, reason)`.
pub fn secops_event<J: Js>(js: &J, scan: &ScanRecord, reason: &str) -> Val {
    let names: Vec<&str> = scan.families.as_arr().unwrap_or(&[]).iter().filter_map(Val::as_str).collect();
    let families = if names.is_empty() { "unknown implant".to_owned() } else { names.join(", ") };
    let truthy = |key: &str| scan.device.str_of(key).filter(|text| !text.is_empty());
    let device = truthy("label").or_else(|| truthy("model")).unwrap_or(&scan.platform).to_owned();
    let retro = reason == "retrohunt";
    let event_id = if retro { format!("spyshield-{}-retro-{}", scan.id, js_num(js.now_ms())) } else { format!("spyshield-{}", scan.id) };
    let timestamp = js.now_iso();
    let title = if scan.verdict == "compromised" {
        format!("Basyrix Shield: {families} on {device}")
    } else {
        format!("Basyrix Shield: suspicious activity on {device}{}", if retro { " (retro-hunt)" } else { "" })
    };
    let severity = match top_severity(scan) {
        "critical" => "critical",
        "high" => "high",
        _ => "medium",
    };
    let confidence = match scan.verdict.as_str() {
        "compromised" => "0.95",
        "suspicious" => "0.6",
        "at_risk" => "0.3",
        "clean" => "0.1",
        _ => "0.5",
    };
    let findings = scan.result.arr_of("findings").iter().take(10).map(|f| {
        let field = |key: &str| f.get(key).cloned();
        crate::val::Builder::new().opt("id", field("id")).opt("title", field("title")).opt("severity", field("severity")).done()
    });
    obj([
        ("event_id", s(event_id)),
        ("tenant_id", s(&scan.tenant_id)),
        ("customer_id", s(&scan.tenant_id)),
        ("timestamp", s(timestamp)),
        ("category", s("threat")),
        ("title", s(title)),
        ("severity", s(severity)),
        ("confidence", Val::Num(confidence.to_owned())),
        ("source_systems", Val::Arr(vec![s("spyshield")])),
        ("status", s("active")),
        ("summary", scan.result.get("summary").cloned().unwrap_or(Val::Null)),
        (
            "linked_records",
            obj([
                ("spyshield_scan_id", s(&scan.id)),
                ("platform", s(&scan.platform)),
                ("device", s(device)),
                ("verdict", s(&scan.verdict)),
                ("families", scan.families.clone()),
                ("findings", Val::Arr(findings.collect())),
            ]),
        ),
    ])
}

fn delivery(ok: bool, status: Option<u16>, detail: impl Into<String>) -> Delivery {
    Delivery { ok, status, detail: detail.into() }
}

async fn post_to_secops<H: Host>(h: &H, path: &str, body: &str) -> Delivery {
    if !h.net().secops_configured() {
        return delivery(false, None, "SecOps forwarding is not configured on this Worker");
    }
    match h.net().secops_post(path, body).await {
        Ok(status) if (200..300).contains(&status) => delivery(true, Some(status), "Delivered to SecOps"),
        Ok(401) => delivery(false, Some(401), "SecOps rejected the ingest key"),
        Ok(status) if status >= 500 => delivery(false, Some(status), format!("SecOps error (HTTP {status})")),
        Ok(status) => delivery(false, Some(status), format!("SecOps answered HTTP {status}")),
        Err(_) => delivery(false, None, "Could not reach SecOps"),
    }
}

pub async fn send_to_secops<H: Host>(h: &H, scan: &ScanRecord, reason: &str) -> Delivery {
    let body = secops_event(h.js(), scan, reason).to_json();
    post_to_secops(h, "/ingest/torq/dashboard-event", &body).await
}

/// Proves the SecOps link (binding reachable, ingest key accepted) without creating an alert.
pub async fn check_secops_link<H: Host>(h: &H) -> Delivery {
    let d = post_to_secops(h, "/ingest/torq/verify", "{}").await;
    if d.ok {
        Delivery { detail: "SecOps accepted the link".to_owned(), ..d }
    } else {
        d
    }
}

/// `signWebhook(secret, timestamp, body)`.
pub async fn sign_webhook<N: Net>(net: &N, secret: &str, timestamp: &str, body: &str) -> Result<String, basyrix_http::Fault> {
    Ok(format!("sha256={}", net.hmac_sha256_hex(secret, &format!("{timestamp}.{body}")).await?))
}

pub async fn send_webhook<H: Host>(h: &H, url: &str, secret: &str, payload: &Val) -> Delivery {
    let body = payload.to_json();
    let ts = js_num((h.js().now_ms() / 1000.0).floor());
    let host = h.js().url(url).map_or_else(|| "the webhook".to_owned(), |parts| parts.host);
    let unreachable = || delivery(false, None, format!("Could not reach {host}"));
    let Ok(signature) = sign_webhook(h.net(), secret, &ts, &body).await else { return unreachable() };
    let headers =
        [("content-type", "application/json"), ("x-spyshield-timestamp", ts.as_str()), ("x-spyshield-signature", signature.as_str())];
    match h.net().fetch("POST", url, &headers, Some(&body)).await {
        Ok(res) if res.ok() => delivery(true, Some(res.status), format!("Delivered to {host}")),
        Ok(res) => delivery(false, Some(res.status), format!("{host} answered HTTP {}", res.status)),
        Err(_) => unreachable(),
    }
}

/// Only public HTTPS endpoints. Workers cannot reach private networks anyway, but rejecting
/// obvious internal targets up front gives a clear error instead of a silent failure.
pub fn valid_webhook_url<J: Js>(js: &J, raw: &Val) -> Option<String> {
    let raw = raw.as_str().filter(|text| js_length(text) <= 2048)?;
    let url = js.url(raw)?;
    if url.protocol != "https:" {
        return None;
    }
    let h = lower(js, &url.hostname);
    // /^(10|127|169\.254|192\.168)\./ and /^172\.(1[6-9]|2\d|3[01])\./
    let private = ["10.", "127.", "169.254.", "192.168."].iter().any(|prefix| h.starts_with(prefix))
        || h.strip_prefix("172.").and_then(|rest| rest.split_once('.')).is_some_and(|(octet, _)| {
            let b = octet.as_bytes();
            b.len() == 2 && matches!((b[0], b[1]), (b'1', b'6'..=b'9') | (b'2', b'0'..=b'9') | (b'3', b'0' | b'1'))
        });
    if h == "localhost" || h.ends_with(".local") || h.ends_with(".internal") || private || h.contains(':') {
        return None;
    }
    Some(url.href)
}
