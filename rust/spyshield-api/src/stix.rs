//! STIX 2.1 bundle to Basyrix Shield's compact feed format: a port of
//! `services/spyshield-api/src/stix.ts`.
//!
//! Every published indicator is a single comparison like `[domain-name:value='weather4free.com']`.
//! Compound patterns are skipped rather than half-matched.

use std::collections::HashSet;

use crate::js::{lower, Js};
use crate::text::{is_js_line_terminator, is_js_whitespace, js_trim};
use crate::val::{s, Builder, Val};

pub const IOC_TYPES: [&str; 13] = [
    "domain",
    "ipv4",
    "email",
    "process",
    "file_path",
    "file_name",
    "sha256",
    "app_id",
    "cert_sha1",
    "cert_sha256",
    "android_property",
    "url",
    "profile_id",
];

fn stix_key_to_type(key: &str) -> Option<&'static str> {
    Some(match key {
        "domain-name:value" => "domain",
        "ipv4-addr:value" => "ipv4",
        "email-addr:value" => "email",
        "process:name" => "process",
        "file:path" => "file_path",
        "file:name" => "file_name",
        "file:hashes.sha256" => "sha256",
        "app:id" => "app_id",
        "app:cert.sha1" => "cert_sha1",
        "app:cert.sha256" => "cert_sha256",
        "android-property:name" => "android_property",
        "url:value" => "url",
        "configuration-profile:id" => "profile_id",
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct FeedFamily {
    pub name: String,
    /// True for ECHAP's "Watchware" entries: overt parental-control and monitoring apps.
    pub watchware: bool,
}

/// Per-feed compact store: values grouped by type, each tagged with an index into `families`.
#[derive(Clone, Debug, PartialEq)]
pub struct CompactFeed {
    pub families: Vec<FeedFamily>,
    /// Types in the order they were first seen, as the JavaScript object keeps them.
    pub iocs: Vec<(String, Vec<(String, usize)>)>,
    /// `count` as stored (a number).
    pub count: Val,
}

impl CompactFeed {
    /// Reads a feed as `JSON.parse` gives it: from the bundled snapshot or a `feeds.data` column.
    pub fn from_val(value: &Val) -> CompactFeed {
        let families = value
            .arr_of("families")
            .iter()
            .map(|f| FeedFamily { name: f.str_of("name").unwrap_or("").to_owned(), watchware: f.get("watchware").is_some_and(Val::truthy) })
            .collect();
        let mut iocs = Vec::new();
        if let Some(Val::Obj(pairs)) = value.get("iocs") {
            for (kind, values) in pairs {
                let entries = values
                    .as_arr()
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|pair| {
                        let pair = pair.as_arr()?;
                        let family =
                            pair.get(1).and_then(Val::as_f64).filter(|n| *n >= 0.0 && n.fract() == 0.0).map_or(usize::MAX, |n| n as usize);
                        Some((pair.first()?.as_str()?.to_owned(), family))
                    })
                    .collect();
                iocs.push((kind.clone(), entries));
            }
        }
        CompactFeed { families, iocs, count: value.get("count").cloned().unwrap_or(Val::Null) }
    }

    /// `JSON.stringify(feed)` for a feed built by [`parse_stix_bundle`].
    pub fn to_val(&self) -> Val {
        let families = self
            .families
            .iter()
            .map(|f| Builder::new().put("name", s(&f.name)).opt("watchware", f.watchware.then_some(Val::Bool(true))).done());
        let iocs = self
            .iocs
            .iter()
            .map(|(kind, values)| {
                (
                    kind.clone(),
                    Val::Arr(values.iter().map(|(value, family)| Val::Arr(vec![s(value), Val::Num(family.to_string())])).collect()),
                )
            })
            .collect();
        Val::Obj(vec![
            ("families".to_owned(), Val::Arr(families.collect())),
            ("iocs".to_owned(), Val::Obj(iocs)),
            ("count".to_owned(), self.count.clone()),
        ])
    }
}

/// Canonical form every comparison uses, on both the feed side and the device side.
pub fn normalize_ioc<J: Js>(js: &J, kind: &str, value: &str) -> String {
    let v = js_trim(value);
    match kind {
        "domain" => {
            let v = lower(js, v);
            let v = v.strip_suffix('.').unwrap_or(&v);
            v.strip_prefix("*.").unwrap_or(v).to_owned()
        }
        "email" | "url" | "app_id" => lower(js, v),
        "sha256" | "cert_sha1" | "cert_sha256" => lower(js, v).chars().filter(|c| matches!(c, '0'..='9' | 'a'..='f')).collect(),
        _ => v.to_owned(),
    }
}

/// `pattern.match(/^\[\s*([a-z0-9-]+:[a-zA-Z0-9_.\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$/)`: the
/// key and the quoted value, still escaped.
fn single_pattern(pattern: &str) -> Option<(&str, &str)> {
    let rest = pattern.strip_prefix('[')?.trim_start_matches(is_js_whitespace);
    let object_len = rest.find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))?;
    if object_len == 0 || !rest[object_len..].starts_with(':') {
        return None;
    }
    let property = &rest[object_len + 1..];
    let property_len = property.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))).unwrap_or(property.len());
    if property_len == 0 {
        return None;
    }
    let key = &rest[..object_len + 1 + property_len];
    let rest = property[property_len..]
        .trim_start_matches(is_js_whitespace)
        .strip_prefix('=')?
        .trim_start_matches(is_js_whitespace)
        .strip_prefix('\'')?;
    let mut chars = rest.char_indices();
    let end = loop {
        match chars.next()? {
            (index, '\'') => break index,
            (_, '\\') => {
                // `\\.`: a backslash and any character but a line terminator.
                if is_js_line_terminator(chars.next()?.1) {
                    return None;
                }
            }
            _ => {}
        }
    };
    let tail = rest[end + 1..].trim_start_matches(is_js_whitespace);
    (tail == "]").then_some((key, &rest[..end]))
}

/// `value.replace(/\\(.)/g, "$1")`.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some(next)) if !is_js_line_terminator(*next) => out.push(chars.next().unwrap_or('\\')),
            _ => out.push(c),
        }
    }
    out
}

/// A `Map` key as JavaScript compares it: primitives by value, objects never equal.
fn map_key(value: Option<&Val>) -> Option<String> {
    match value {
        None => Some("u".to_owned()),
        Some(Val::Arr(_) | Val::Obj(_)) => None,
        Some(primitive) => Some(primitive.to_json()),
    }
}

/// `parseStixBundle(bundle, fallbackFamily)`. `Err` is the message of the error the TypeScript
/// throws.
pub fn parse_stix_bundle<J: Js>(js: &J, bundle: &Val, fallback_family: &str) -> Result<CompactFeed, String> {
    let Some(Val::Arr(objects)) = bundle.get("objects") else { return Err("not a STIX bundle: missing objects[]".to_owned()) };
    if objects.iter().any(Val::is_null) {
        // `o.type` on a null element.
        return Err("Cannot read properties of null (reading 'type')".to_owned());
    }
    let kind = |o: &Val| o.str_of("type").map(str::to_owned);

    let mut families: Vec<FeedFamily> = Vec::new();
    let mut family_index_by_id: Vec<(String, usize)> = Vec::new();
    for o in objects.iter().filter(|o| kind(o).as_deref() == Some("malware")) {
        if let Some(key) = map_key(o.get("id")) {
            family_index_by_id.retain(|(k, _)| *k != key);
            family_index_by_id.push((key, families.len()));
        }
        let name = match o.get("name") {
            Some(Val::Str(name)) if !name.is_empty() => name.clone(),
            Some(Val::Num(text)) if text != "0" => text.clone(),
            Some(Val::Bool(true)) => "true".to_owned(),
            _ => fallback_family.to_owned(),
        };
        let watchware = o.str_of("description").is_some_and(|d| lower(js, d).contains("watchware"));
        families.push(FeedFamily { name, watchware });
    }
    if families.is_empty() {
        families.push(FeedFamily { name: fallback_family.to_owned(), watchware: false });
    }

    let mut family_of_indicator: Vec<(String, usize)> = Vec::new();
    for o in objects.iter().filter(|o| kind(o).as_deref() == Some("relationship")) {
        let truthy = |key: &str| o.get(key).is_some_and(Val::truthy);
        if o.str_of("relationship_type") != Some("indicates") || !truthy("source_ref") || !truthy("target_ref") {
            continue;
        }
        let Some(target) = map_key(o.get("target_ref")) else { continue };
        let Some(index) = family_index_by_id.iter().find(|(k, _)| *k == target).map(|(_, i)| *i) else { continue };
        if let Some(source) = map_key(o.get("source_ref")) {
            family_of_indicator.retain(|(k, _)| *k != source);
            family_of_indicator.push((source, index));
        }
    }
    let family_of: std::collections::HashMap<&str, usize> = family_of_indicator.iter().map(|(k, i)| (k.as_str(), *i)).collect();

    let mut seen: HashSet<(String, String, usize)> = HashSet::new();
    let mut iocs: Vec<(String, Vec<(String, usize)>)> = Vec::new();
    let mut count = 0usize;
    for o in objects.iter().filter(|o| kind(o).as_deref() == Some("indicator")) {
        let Some(pattern) = o.str_of("pattern") else { continue };
        let Some((key, quoted)) = single_pattern(js_trim(pattern)) else { continue };
        let Some(ioc_type) = stix_key_to_type(key) else { continue };
        let value = normalize_ioc(js, ioc_type, &unescape(quoted));
        if value.is_empty() {
            continue;
        }
        let family = map_key(o.get("id")).and_then(|id| family_of.get(id.as_str()).copied()).unwrap_or(0);
        if !seen.insert((ioc_type.to_owned(), value.clone(), family)) {
            continue;
        }
        match iocs.iter_mut().find(|(kind, _)| kind == ioc_type) {
            Some((_, values)) => values.push((value, family)),
            None => iocs.push((ioc_type.to_owned(), vec![(value, family)])),
        }
        count += 1;
    }
    Ok(CompactFeed { families, iocs, count: Val::Num(count.to_string()) })
}
