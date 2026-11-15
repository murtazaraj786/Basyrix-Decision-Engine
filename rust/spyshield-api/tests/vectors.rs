//! Golden vectors: the outputs of the production TypeScript (services/spyshield-api) over fixed
//! inputs, written by `services/contract-tests/vectors/spyshield.mjs`. The Rust port must
//! reproduce every one exactly.

use serde_json::Value;
use spyshield_api::catalog::{discover_feeds, feeds, FREE_FEED_IDS, MVT_INDEX_URL};
use spyshield_api::detect::detect;
use spyshield_api::detect::heuristics::link_heuristics;
use spyshield_api::detect::ioc::{host_of, is_ipv4, slug};
use spyshield_api::entitlements::{all_entitlements, apply_plan, plan_for};
use spyshield_api::iocs::{load_index, snapshot, FEED_SCHEMA};
use spyshield_api::js::Js;
use spyshield_api::malware::{parse_malware_bazaar_csv, parse_threatfox_json, parse_urlhaus_text, MALWARE_SCHEMA, MALWARE_SOURCES};
use spyshield_api::stix::{normalize_ioc, parse_stix_bundle, CompactFeed, IOC_TYPES};
use spyshield_api::store::ensure_schema;
use spyshield_api::testing::{TestHost, TestJs};
use spyshield_api::text::js_num;
use spyshield_api::types::{Finding, ScanSubmission};
use spyshield_api::val::{obj, s, Val};
use spyshield_api::validate::parse_submission;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("vector JSON")
}

fn text(v: &Value) -> &str {
    v.as_str().expect("string")
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn fnv(text: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for unit in text.encode_utf16() {
        hash ^= u32::from(unit);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

/// Collects mismatches so one run reports every failing case.
#[derive(Default)]
struct Report(Vec<String>);

impl Report {
    fn eq(&mut self, what: &str, input: &dyn std::fmt::Debug, got: &str, want: &str) {
        if got != want {
            let clip = |t: &str| t.chars().take(600).collect::<String>();
            self.0.push(format!("{what} {input:?}\n   got: {}\n  want: {}", clip(got), clip(want)));
        }
    }
    fn finish(self) {
        assert!(self.0.is_empty(), "{} mismatches:\n{}", self.0.len(), self.0.join("\n"));
    }
}

fn js_string(text: &str) -> String {
    s(text).to_json()
}

#[test]
fn strings_numbers_and_urls() {
    let v = load("pure.json");
    let js = TestJs::new();
    let mut r = Report::default();
    for case in v["lower_upper"].as_array().unwrap() {
        let input = text(&case[0]);
        r.eq("lower", &input, &js.lower(input), text(&case[1]));
        r.eq("upper", &input, &js.upper(input), text(&case[2]));
        r.eq("trim", &input, basyrix_http::text::js_trim(input), text(&case[3]));
        r.eq("length", &input, &basyrix_http::text::js_length(input).to_string(), &case[4].to_string());
    }
    for case in v["numbers"].as_array().unwrap() {
        let n: f64 = text(&case[0]).parse().unwrap();
        r.eq("js_num", &case[0], &js_num(n), text(&case[1]));
    }
    for case in v["normalize"].as_array().unwrap() {
        r.eq("normalize", &case, &normalize_ioc(&js, text(&case[0]), text(&case[1])), text(&case[2]));
    }
    for case in v["slug"].as_array().unwrap() {
        r.eq("slug", &case[0], &slug(&js, text(&case[0])), text(&case[1]));
    }
    for case in v["ipv4"].as_array().unwrap() {
        r.eq("ipv4", &case[0], &is_ipv4(text(&case[0])).to_string(), &case[1].to_string());
    }
    for case in v["host_of"].as_array().unwrap() {
        let got = host_of(&js, text(&case[0])).map_or("null".to_owned(), |h| js_string(&h));
        r.eq("host_of", &case[0], &got, &case[1].to_string());
    }
    for case in v["find_urls"].as_array().unwrap() {
        let got = Val::Arr(js.find_urls(text(&case[0])).into_iter().map(s).collect()).to_json();
        r.eq("find_urls", &case[0], &got, &serde_json::to_string(&case[1]).unwrap());
    }
    for case in v["link_heuristics"].as_array().unwrap() {
        let urls: Vec<String> = case[0].as_array().unwrap().iter().map(|u| text(u).to_owned()).collect();
        let got = Val::Arr(link_heuristics(&js, &urls).iter().map(Finding::to_val).collect()).to_json();
        r.eq("link_heuristics", &case[0], &got, text(&case[1]));
    }
    assert_eq!(text(&v["url_re"]["source"]), spyshield_api::js::URL_RE_SOURCE);
    assert_eq!(text(&v["url_re"]["flags"]), "gi");
    r.finish();
}

#[test]
fn stix_catalog_and_parsers() {
    let v = load("pure.json");
    let js = TestJs::new();
    let mut r = Report::default();
    assert_eq!(IOC_TYPES.len(), 13);
    for case in v["stix"].as_array().unwrap() {
        let bundle = Val::parse(text(&case["bundle"])).expect("bundle");
        match parse_stix_bundle(&js, &bundle, text(&case["fallback"])) {
            Ok(feed) => r.eq("stix", &case["name"], &feed.to_val().to_json(), case["out"].as_str().unwrap_or("<error expected>")),
            Err(message) => r.eq("stix error", &case["name"], &message, case["error"].as_str().unwrap_or("<output expected>")),
        }
    }
    for case in v["bundled"].as_array().unwrap() {
        let path = format!("{}/../../services/spyshield-api/feeds/{}", env!("CARGO_MANIFEST_DIR"), text(&case["file"]));
        let bundle = Val::parse(&std::fs::read_to_string(path).expect("bundled feed")).expect("bundle");
        let out = parse_stix_bundle(&js, &bundle, text(&case["name"])).expect("bundled feed parses").to_val().to_json();
        r.eq("bundled", &case["id"], &format!("{} {}", utf16_len(&out), fnv(&out)), &format!("{} {}", case["len"], text(&case["hash"])));
        let snap = snapshot();
        r.eq("bundled snapshot", &case["id"], &snap.feed(text(&case["id"])).expect("in snapshot").to_val().to_json(), &out);
    }
    let lower = |t: &str| js.lower(t);
    for case in v["discover"].as_array().unwrap() {
        let got = Val::Arr(discover_feeds(text(&case[0]), feeds(), &lower).iter().map(|f| f.to_val()).collect()).to_json();
        r.eq("discover", &case[0], &got, text(&case[1]));
    }
    let list = |iocs: Vec<spyshield_api::malware::MalwareIoc>| Val::Arr(iocs.iter().map(|i| i.to_val()).collect()).to_json();
    for case in v["parsers"]["bazaar"].as_array().unwrap() {
        r.eq("bazaar", &case[0], &list(parse_malware_bazaar_csv(&js, text(&case[0]))), text(&case[1]));
    }
    for case in v["parsers"]["threatfox"].as_array().unwrap() {
        let data = Val::parse(text(&case[0])).expect("threatfox input");
        r.eq("threatfox", &case[0], &list(parse_threatfox_json(&js, &data)), text(&case[1]));
    }
    for case in v["parsers"]["urlhaus"].as_array().unwrap() {
        r.eq("urlhaus", &case[0], &list(parse_urlhaus_text(&js, text(&case[0]))), text(&case[1]));
    }
    r.eq("feeds", &"", &Val::Arr(feeds().iter().map(|f| f.to_val()).collect()).to_json(), text(&v["feeds"]));
    r.eq("free_feed_ids", &"", &serde_json::to_string(&FREE_FEED_IDS).unwrap(), &v["free_feed_ids"].to_string());
    r.eq("mvt_index_url", &"", MVT_INDEX_URL, text(&v["mvt_index_url"]));
    let sources = Val::Obj(
        MALWARE_SOURCES.iter().map(|m| (m.id.to_owned(), obj([("name", s(m.name)), ("url", s(m.url)), ("home", s(m.home))]))).collect(),
    );
    r.eq("malware_sources", &"", &sources.to_json(), text(&v["malware_sources"]));
    r.finish();
}

fn submission_val(sub: &ScanSubmission) -> Val {
    let mut pairs = vec![("platform".to_owned(), s(&sub.platform)), ("source".to_owned(), s(&sub.source))];
    if let Some(device) = &sub.device {
        pairs.push(("device".to_owned(), device.to_val()));
    }
    pairs.push(("artifacts".to_owned(), sub.artifacts.to_val()));
    Val::Obj(pairs)
}

#[test]
fn validation_and_plans() {
    let v = load("pure.json");
    let mut r = Report::default();
    for case in v["validation"].as_array().unwrap() {
        let body = Val::parse(text(&case[0])).expect("body");
        let got = match parse_submission(&body) {
            Ok(sub) => submission_val(&sub).to_json(),
            Err(detail) => js_string(detail),
        };
        r.eq("validation", &case[0], &got, text(&case[1]));
    }
    for case in v["plans"].as_array().unwrap() {
        let roles: Vec<String> = case[0].as_array().unwrap().iter().map(|x| text(x).to_owned()).collect();
        r.eq("plan", &case[0], plan_for(&roles), text(&case[1]));
    }
    r.eq("entitlements", &"", &all_entitlements(), text(&v["entitlements"]));
    r.finish();
}

fn pinned_host(v: &Value) -> TestHost {
    let host = TestHost::default();
    host.js.pinned.set(Some(v["now_ms"].as_f64().unwrap()));
    host
}

#[test]
fn schema_and_index() {
    let v = load("pure.json");
    let host = pinned_host(&v);
    let index = pollster::block_on(load_index(&host)).expect("index");
    assert_eq!(index.total as u64, v["snapshot_total"].as_u64().unwrap());
    assert_eq!(snapshot().generated_at, text(&v["snapshot_generated_at"]));
    assert_eq!(index.feed_summary().to_json(), text(&v["feed_summary"]));
    assert_eq!(FEED_SCHEMA, text(&v["schema"]["feed"]));
    assert_eq!(serde_json::to_value(MALWARE_SCHEMA).unwrap(), v["schema"]["malware"]);

    let fresh = TestHost::default();
    pollster::block_on(ensure_schema(&fresh)).expect("schema");
    assert_eq!(serde_json::to_value(&*fresh.db.log.borrow()).unwrap(), v["schema"]["store"]);
    // Once per isolate.
    pollster::block_on(ensure_schema(&fresh)).expect("schema");
    assert_eq!(fresh.db.log.borrow().len(), v["schema"]["store"].as_array().unwrap().len());
}

/// `feedSubmission` in spyshield.mjs.
fn feed_submission(js: &TestJs, feed: &CompactFeed, index: usize, variant: bool) -> Val {
    let platform = if index.is_multiple_of(2) { "ios" } else { "android" };
    let mut a: Vec<(String, Val)> = Vec::new();
    let mut push = |key: &str, value: Val| match a.iter_mut().find(|(k, _)| k == key) {
        Some((_, Val::Arr(items))) => items.push(value),
        _ => a.push((key.to_owned(), Val::Arr(vec![value]))),
    };
    let up = |t: &str| js.upper(t);
    for (kind, values) in &feed.iocs {
        for (value, _) in values {
            match kind.as_str() {
                "domain" => push("domains", s(if variant { format!("Sub.{}.", up(value)) } else { value.clone() })),
                "ipv4" => push("ips", s(value)),
                "email" => push("emails", s(if variant { format!(" {} ", up(value)) } else { value.clone() })),
                "process" => push("processes", obj([("name", s(value))])),
                "file_path" => {
                    push("file_paths", s(if variant && value.ends_with('/') { format!("{value}child/file.bin") } else { value.clone() }))
                }
                "file_name" => push("file_names", s(value)),
                "sha256" => push("file_hashes", s(if variant { up(value) } else { value.clone() })),
                "app_id" => push("packages", obj([("id", s(if variant { up(value) } else { value.clone() }))])),
                "cert_sha1" => push("packages", obj([("id", s("cert.holder")), ("cert_sha1", Val::Arr(vec![s(value)]))])),
                "cert_sha256" => push("packages", obj([("id", s("cert.holder")), ("cert_sha256", Val::Arr(vec![s(value)]))])),
                "android_property" => push("android_properties", s(value)),
                "url" => push("urls", s(value)),
                "profile_id" => push("profiles", s(value)),
                _ => {}
            }
        }
    }
    let device = if platform == "ios" { obj([("os_version", s("26.7.1"))]) } else { Val::Obj(Vec::new()) };
    obj([("platform", s(platform)), ("source", s("manual")), ("device", device), ("artifacts", Val::Obj(a))])
}

#[test]
fn detection() {
    let v = load("detect.json");
    let host = pinned_host(&v);
    let index = pollster::block_on(load_index(&host)).expect("index");
    let mut r = Report::default();
    for case in v["detections"].as_array().unwrap() {
        let sub = ScanSubmission::from_val(&Val::parse(text(&case["submission"])).unwrap()).expect("submission");
        let extra = Val::parse(text(&case["extra"])).unwrap().as_arr().unwrap().iter().map(Finding::from_val).collect();
        let out = detect(&host.js, &sub, &index, extra).to_val();
        r.eq("detect", &case["name"], &out.to_json(), text(&case["out"]));
        for (plan, want) in ["free", "pro", "enterprise"].iter().zip(case["plans"].as_array().unwrap()) {
            r.eq(&format!("plan {plan}"), &case["name"], &apply_plan(&out, plan).to_json(), text(want));
        }
    }
    let snap = snapshot();
    let mut scans = v["feed_scans"].as_array().unwrap().iter();
    for (i, (id, feed)) in snap.feeds.iter().enumerate() {
        for variant in [false, true] {
            let want = scans.next().expect("a feed scan per snapshot feed and variant");
            assert_eq!(text(&want["feed"]), id);
            let sub = ScanSubmission::from_val(&feed_submission(&host.js, feed, i, variant)).expect("submission");
            let result = detect(&host.js, &sub, &index, Vec::new());
            let out = result.to_val();
            let (full, free) = (out.to_json(), apply_plan(&out, "free").to_json());
            let ids = Val::Arr(result.findings.iter().map(|f| s(&f.id)).collect()).to_json();
            let label = format!("{id} variant {}", u8::from(variant));
            r.eq("feed scan findings", &label, &ids, &want["findings"].to_string());
            r.eq("feed scan verdict", &label, result.verdict, text(&want["verdict"]));
            r.eq("feed scan", &label, &format!("{} {}", utf16_len(&full), fnv(&full)), &format!("{} {}", want["len"], text(&want["hash"])));
            r.eq(
                "feed scan free",
                &label,
                &format!("{} {}", utf16_len(&free), fnv(&free)),
                &format!("{} {}", want["free_len"], text(&want["free_hash"])),
            );
        }
    }
    assert!(scans.next().is_none());
    r.finish();
}

#[test]
fn outbound() {
    use spyshield_api::outbound::{secops_event, sign_webhook, valid_webhook_url};
    use spyshield_api::store::ScanRecord;
    let v = load("pure.json");
    let host = pinned_host(&v);
    let mut r = Report::default();
    for case in v["webhook_url"].as_array().unwrap() {
        let raw = Val::parse(text(&case[0])).expect("input");
        let got = valid_webhook_url(&host.js, &raw).map_or("null".to_owned(), |url| js_string(&url));
        r.eq("webhook_url", &case[0], &got, &case[1].to_string());
    }
    for case in v["events"].as_array().unwrap() {
        let scan = Val::parse(text(&case["scan"])).expect("scan");
        let field = |key: &str| scan.str_of(key).unwrap_or("").to_owned();
        let record = ScanRecord {
            id: field("id"),
            tenant_id: field("tenant_id"),
            subject: field("subject"),
            platform: field("platform"),
            source: field("source"),
            device: scan.get("device").cloned().unwrap_or(Val::Null),
            result: scan.get("result").cloned().unwrap_or(Val::Null),
            verdict: field("verdict"),
            score: scan.get("score").cloned().unwrap_or(Val::Null),
            families: scan.get("families").cloned().unwrap_or(Val::Null),
            country: scan.str_of("country").map(str::to_owned),
            enrollment_id: scan.str_of("enrollment_id").map(str::to_owned),
            created_at: field("created_at"),
            retro_at: Val::Null,
            artifacts: None,
        };
        r.eq("secops event", &case["reason"], &secops_event(&host.js, &record, text(&case["reason"])).to_json(), text(&case["out"]));
    }
    for case in v["signatures"].as_array().unwrap() {
        let Some(want) = case["out"].as_str() else { continue };
        let got =
            pollster::block_on(sign_webhook(&host.net, text(&case["secret"]), text(&case["ts"]), text(&case["body"]))).expect("signature");
        r.eq("signature", &case["secret"], &got, want);
    }
    r.finish();
}
