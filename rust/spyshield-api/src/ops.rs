//! Background operations: refreshing threat-intel feeds, retro-hunting old scans against new
//! indicators, and the aggregate God's Eye view. A port of `services/spyshield-api/src/ops.ts`.

use basyrix_http::{Bind, Db, Fault, Object, Runtime};

use crate::catalog::{discover_feeds, feeds, FeedDef, MVT_INDEX_URL};
use crate::detect::detect;
use crate::iocs::{load_index, save_feed};
use crate::js::{Host, Js, Net};
use crate::malware::{match_malware, refresh_malware_feeds};
use crate::outbound::{send_to_secops, send_webhook};
use crate::stix::parse_stix_bundle;
use crate::store::{
    add_alert, cell, enrollment_by_id, ensure_schema, expire_artifacts, families_of, mark_retro_checked, record_delivery,
    scans_for_retrohunt, text, update_scan_result, ScanRecord,
};
use crate::text::js_num;
use crate::types::{Artifacts, Device, Finding, ScanSubmission};
use crate::val::{obj, s, Builder, Val};

// ---- feeds ---------------------------------------------------------------------------------------

async fn pull_feed<H: Host>(h: &H, feed: &FeedDef) -> Result<Val, String> {
    let res = h.net().fetch("GET", &feed.url, &[], None).await?;
    if !res.ok() {
        return Err(format!("HTTP {}", res.status));
    }
    let json = h.js().json_parse(&res.body)?;
    let bundle = Val::parse(json.as_str()).ok_or("feed is not readable JSON")?;
    let data = parse_stix_bundle(h.js(), &bundle, &feed.name)?;
    if data.count.as_f64() == Some(0.0) {
        return Err("feed parsed to zero indicators; keeping previous set".to_owned());
    }
    save_feed(h, feed, &data).await.map_err(|fault| fault.0)?;
    Ok(data.count)
}

/// Pulls every feed (plus any MVT has added since this build) into D1. One feed failing never
/// blocks the rest, and a failed feed keeps its previous indicators.
pub async fn refresh_feeds<H: Host>(h: &H, only: Option<&str>) -> Result<Val, Fault> {
    // Bundled feeds have no upstream to pull; they change with a deploy (and its snapshot).
    let mut list: Vec<FeedDef> = feeds().iter().filter(|f| f.bundled.is_none()).cloned().collect();
    let mut discovered = Vec::new();
    match only {
        None => {
            // The index is a nice-to-have; the known feeds still refresh without it.
            if let Ok(res) = h.net().fetch("GET", MVT_INDEX_URL, &[], None).await {
                if res.ok() {
                    let lower = |text: &str| crate::js::lower(h.js(), text);
                    let extra = discover_feeds(&res.body, feeds(), &lower);
                    discovered.extend(extra.iter().map(|f| s(&f.id)));
                    list.extend(extra);
                }
            }
        }
        Some(id) => list.retain(|f| f.id == id),
    }
    let (mut refreshed, mut failed) = (Vec::new(), Vec::new());
    for feed in &list {
        match pull_feed(h, feed).await {
            Ok(count) => refreshed.push(obj([("id", s(&feed.id)), ("indicators", count)])),
            Err(error) => failed.push(obj([("id", s(&feed.id)), ("error", s(error))])),
        }
    }
    Ok(obj([("refreshed", Val::Arr(refreshed)), ("failed", Val::Arr(failed)), ("discovered", Val::Arr(discovered))]))
}

// ---- retro-hunt ----------------------------------------------------------------------------------

/// When researchers publish a new campaign, phones scanned last month may already have been hit.
/// Re-runs detection over stored (minimized) artifacts and raises an alert (in-app, SecOps,
/// webhook) for any scan that now matches something it did not before.
pub async fn retrohunt<H: Host>(h: &H, batch: i64) -> Result<Val, Fault> {
    ensure_schema(h).await?;
    let index = load_index(h).await?;
    let scans = scans_for_retrohunt(h, batch).await?;
    let mut new_hits = Vec::new();

    for scan in &scans {
        let artifacts = scan.artifacts.as_ref().map(Artifacts::from_val).unwrap_or_default();
        let submission = ScanSubmission {
            platform: scan.platform.clone(),
            source: scan.source.clone(),
            device: matches!(scan.device, Val::Obj(_)).then(|| Device::from_val(&scan.device)),
            artifacts,
        };
        let extra = match_malware(h, &submission.artifacts).await?;
        let fresh = detect(h.js(), &submission, &index, extra);
        let before: Vec<&str> =
            scan.result.arr_of("findings").iter().filter(|f| f.str_of("kind") == Some("ioc")).filter_map(|f| f.str_of("id")).collect();
        let added: Vec<&Finding> = fresh.findings.iter().filter(|f| f.kind == "ioc" && !before.contains(&f.id.as_str())).collect();
        if added.is_empty() {
            mark_retro_checked(h, &scan.id).await?;
            continue;
        }
        update_scan_result(h, &scan.id, &fresh).await?;
        let result = fresh.to_val();
        let updated = ScanRecord { families: families_of(&result), result, verdict: fresh.verdict.to_owned(), ..scan.clone() };
        new_hits.push(obj([
            ("scan_id", s(&scan.id)),
            ("verdict", s(fresh.verdict)),
            ("new_findings", Val::Arr(added.iter().map(|f| s(&f.id)).collect())),
        ]));

        let title = if fresh.verdict == "compromised" {
            "A past scan now matches known spyware or malware"
        } else {
            "A past scan matches newly published indicators"
        };
        add_alert(h, &scan.tenant_id, &scan.subject, &scan.id, title, fresh.verdict).await?;
        let Some(enrollment_id) = scan.enrollment_id.as_deref().filter(|id| !id.is_empty()) else { continue };
        let live = enrollment_by_id(h, enrollment_id).await?.filter(|enr| enr.revoked_at.as_deref().is_none_or(str::is_empty));
        let Some(enr) = live else { continue };
        if enr.forward_secops {
            let d = send_to_secops(h, &updated, "retrohunt").await;
            record_delivery(h, &enr.id, "secops", &d, "retrohunt").await?;
        }
        let truthy = |value: &Option<String>| value.clone().filter(|text| !text.is_empty());
        if let (Some(url), Some(secret)) = (truthy(&enr.webhook_url), truthy(&enr.webhook_secret)) {
            let payload = obj([
                ("type", s("spyshield.retrohunt")),
                ("scan_id", s(&scan.id)),
                ("verdict", s(fresh.verdict)),
                ("findings", Val::Arr(added.iter().map(|f| f.to_val()).collect())),
            ]);
            let d = send_webhook(h, &url, &secret, &payload).await;
            record_delivery(h, &enr.id, "webhook", &d, "retrohunt").await?;
        }
    }
    Ok(obj([("checked", Val::Num(scans.len().to_string())), ("new_hits", Val::Arr(new_hits))]))
}

/// The daily cron.
pub async fn scheduled<H: Host>(h: &H) -> Result<(), Fault> {
    crate::family::expire_family_data(h).await?;
    refresh_feeds(h, None).await?;
    refresh_malware_feeds(h).await?;
    retrohunt(h, 200).await?;
    expire_artifacts(h).await
}

// ---- God's Eye -----------------------------------------------------------------------------------

fn row_val(row: &Object) -> Val {
    Val::parse(&row.to_json()).unwrap_or(Val::Null)
}

fn rows(list: &[Object]) -> Val {
    Val::Arr(list.iter().map(row_val).collect())
}

const SUMS: &str = "\n        SUM(CASE WHEN verdict = 'compromised' THEN 1 ELSE 0 END) AS compromised,\n        SUM(CASE WHEN verdict = 'suspicious' THEN 1 ELSE 0 END) AS suspicious";

/// The operator's global picture: where spyware is being found, which families, how fast. Built
/// only from aggregates. A platform admin's cross-tenant view (`tenant_id` `None`) carries no
/// device labels or subjects at all; an enterprise sees its own fleet with device labels.
pub async fn godseye<H: Host>(h: &H, tenant_id: Option<&str>, days: f64) -> Result<Val, Fault> {
    ensure_schema(h).await?;
    let db = h.db();
    let since = h.js().iso_from_ms(h.js().now_ms() - days * 86_400_000.0);
    let filter = if tenant_id.is_none() { "WHERE created_at >= ?" } else { "WHERE created_at >= ? AND tenant_id = ?" };
    let mut binds = vec![Bind::text(since)];
    binds.extend(tenant_id.map(Bind::text));

    let totals_sql = format!(
        "SELECT COUNT(*) AS scans,{SUMS},\n        SUM(CASE WHEN verdict = 'at_risk' THEN 1 ELSE 0 END) AS at_risk,\n        SUM(CASE WHEN verdict = 'clean' THEN 1 ELSE 0 END) AS clean,\n        SUM(CASE WHEN platform = 'ios' THEN 1 ELSE 0 END) AS ios,\n        SUM(CASE WHEN platform = 'android' THEN 1 ELSE 0 END) AS android\n       FROM scans {filter}"
    );
    let totals = db.first(&totals_sql, &binds).await?;
    let countries_sql = format!(
        "SELECT COALESCE(country, 'XX') AS country, COUNT(*) AS scans,{SUMS}\n       FROM scans {filter} GROUP BY COALESCE(country, 'XX') ORDER BY compromised DESC, suspicious DESC, scans DESC LIMIT 250"
    );
    let countries = db.all(&countries_sql, &binds).await?;
    let timeline_sql =
        format!("SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS scans,{SUMS}\n       FROM scans {filter} GROUP BY day ORDER BY day");
    let timeline = db.all(&timeline_sql, &binds).await?;

    let parsed = |row: &Object, name: &str| -> Result<Val, Fault> {
        Val::parse(&text(row, name).unwrap_or_default()).ok_or_else(|| Fault::new(format!("scans.{name} is not readable JSON")))
    };
    let hit_rows = db.all(&format!("SELECT families_json, verdict FROM scans {filter} AND families_json != '[]'"), &binds).await?;
    let mut family_counts: Vec<(Val, u64)> = Vec::new();
    for row in &hit_rows {
        for family in parsed(row, "families_json")?.as_arr().unwrap_or(&[]) {
            match family_counts.iter_mut().find(|(name, _)| name == family) {
                Some((_, hits)) => *hits += 1,
                None => family_counts.push((family.clone(), 1)),
            }
        }
    }
    family_counts.sort_by_key(|(_, hits)| std::cmp::Reverse(*hits));

    let recent_sql = format!(
        "SELECT created_at, country, platform, verdict, families_json, device_json FROM scans {filter} AND verdict IN ('compromised', 'suspicious') ORDER BY created_at DESC LIMIT 40"
    );
    let mut recent = Vec::new();
    for row in &db.all(&recent_sql, &binds).await? {
        let country = cell(row, "country");
        let mut entry = Builder::new()
            .put("ts", cell(row, "created_at"))
            .put("country", if country.is_null() { s("XX") } else { country })
            .put("platform", cell(row, "platform"))
            .put("verdict", cell(row, "verdict"))
            .put("families", parsed(row, "families_json")?);
        if tenant_id.is_some() {
            let device = parsed(row, "device_json")?;
            let present = |key: &str| device.get(key).filter(|value| !value.is_null()).cloned();
            entry = entry.put("device", present("label").or_else(|| present("model")).unwrap_or(Val::Null));
        }
        recent.push(entry.done());
    }

    let index = load_index(h).await?;
    let families = family_counts.into_iter().map(|(family, hits)| obj([("family", family), ("hits", Val::Num(hits.to_string()))]));
    Ok(obj([
        ("scope", s(if tenant_id.is_none() { "global" } else { "tenant" })),
        ("window_days", Val::Num(js_num(days))),
        ("totals", totals.as_ref().map_or_else(|| Val::Obj(Vec::new()), row_val)),
        ("countries", rows(&countries)),
        ("timeline", rows(&timeline)),
        ("families", Val::Arr(families.collect())),
        ("recent", Val::Arr(recent)),
        ("intel", obj([("indicators", Val::Num(index.total.to_string())), ("feeds", index.feed_summary())])),
    ]))
}
