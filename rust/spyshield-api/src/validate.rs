//! Untrusted input to `ScanSubmission`: a port of `services/spyshield-api/src/validate.ts`.
//! Anything not explicitly listed is dropped, every string is length-capped and every list is
//! count-capped, so a hostile client can neither bloat storage nor smuggle extra data (contacts,
//! messages) into a scan record.

use crate::text::js_prefix;
use crate::types::{Artifacts, Crash, Device, PackageInfo, Posture, Process, ScanSubmission, ShutdownDelay};
use crate::val::Val;

const MAX_STR: usize = 512;
const MAX_LIST: usize = 5000;
const MAX_PACKAGES: usize = 3000;

static EMPTY: Val = Val::Null;

/// `obj(v)[key]`: a property of a plain object, `undefined` for anything else.
fn prop<'a>(value: &'a Val, key: &str) -> &'a Val {
    value.get(key).unwrap_or(&EMPTY)
}

fn text(value: &Val, max: usize) -> Option<String> {
    value.as_str().filter(|text| !text.is_empty()).map(|text| js_prefix(text, max).to_owned()).filter(|text| !text.is_empty())
}

fn flag(value: &Val) -> Option<bool> {
    match value {
        Val::Bool(b) => Some(*b),
        _ => None,
    }
}

fn text_list(value: &Val, max: usize) -> Option<Vec<String>> {
    value.as_arr().map(|items| items.iter().filter_map(|item| text(item, MAX_STR)).take(max).collect())
}

fn list<T>(value: &Val, max: usize, map: impl Fn(&Val) -> Option<T>) -> Option<Vec<T>> {
    let items = value.as_arr()?;
    let mut out = Vec::new();
    for item in items {
        if out.len() >= max {
            break;
        }
        // obj(item): anything that is not a plain object reads as an empty one.
        let item = if matches!(item, Val::Obj(_)) { item } else { &EMPTY };
        out.extend(map(item));
    }
    Some(out)
}

fn number(value: &Val) -> Option<String> {
    match value {
        Val::Num(text) => Some(text.clone()),
        _ => None,
    }
}

fn package(o: &Val) -> Option<PackageInfo> {
    Some(PackageInfo {
        id: text(prop(o, "id"), 256)?,
        label: text(prop(o, "label"), 128),
        installer: if prop(o, "installer").is_null() && o.get("installer").is_some() {
            Some(None)
        } else {
            text(prop(o, "installer"), 256).map(Some)
        },
        system: flag(prop(o, "system")),
        enabled: flag(prop(o, "enabled")),
        launcher: flag(prop(o, "launcher")),
        cert_sha1: text_list(prop(o, "cert_sha1"), 8),
        cert_sha256: text_list(prop(o, "cert_sha256"), 8),
        apk_sha256: text(prop(o, "apk_sha256"), 64),
        permissions: text_list(prop(o, "permissions"), 200),
        first_install: text(prop(o, "first_install"), 40),
    })
}

fn posture(o: &Val) -> Posture {
    let tri = |key: &str| if o.get(key).is_some_and(Val::is_null) { Some(None) } else { flag(prop(o, key)).map(Some) };
    Posture {
        rooted: flag(prop(o, "rooted")),
        bootloader_unlocked: flag(prop(o, "bootloader_unlocked")),
        selinux: text(prop(o, "selinux"), 32),
        adb_enabled: flag(prop(o, "adb_enabled")),
        developer_options: flag(prop(o, "developer_options")),
        unknown_sources: flag(prop(o, "unknown_sources")),
        play_protect: tri("play_protect"),
        lockdown_mode: tri("lockdown_mode"),
    }
}

/// `parseSubmission(body)`. `Err` is the `detail` of the 400.
pub fn parse_submission(body: &Val) -> Result<ScanSubmission, &'static str> {
    let platform = match prop(body, "platform").as_str() {
        Some(platform @ ("ios" | "android")) => platform.to_owned(),
        _ => return Err("platform must be 'ios' or 'android'"),
    };
    // Not `unwrap_or`: a string outside the list is "manual" too.
    #[allow(clippy::manual_unwrap_or)]
    let source = match prop(body, "source").as_str() {
        Some(source @ ("sysdiagnose" | "bugreport" | "android_app" | "link" | "manual")) => source,
        _ => "manual",
    };
    let d = prop(body, "device");
    let device = Device {
        model: text(prop(d, "model"), 128),
        manufacturer: text(prop(d, "manufacturer"), 128),
        os_version: text(prop(d, "os_version"), 32),
        build: text(prop(d, "build"), 64),
        security_patch: text(prop(d, "security_patch"), 16),
        label: text(prop(d, "label"), 128),
    };
    let a = prop(body, "artifacts");
    let artifacts = Artifacts {
        processes: list(prop(a, "processes"), MAX_LIST, |o| {
            Some(Process { name: text(prop(o, "name"), 256)?, path: text(prop(o, "path"), MAX_STR) })
        }),
        shutdown_delays: list(prop(a, "shutdown_delays"), MAX_LIST, |o| {
            Some(ShutdownDelay { path: text(prop(o, "path"), MAX_STR)?, pid: number(prop(o, "pid")), count: number(prop(o, "count")) })
        }),
        crashes: list(prop(a, "crashes"), MAX_LIST, |o| {
            Some(Crash { process: text(prop(o, "process"), 256)?, exception: text(prop(o, "exception"), 128), ts: text(prop(o, "ts"), 40) })
        }),
        file_paths: text_list(prop(a, "file_paths"), MAX_LIST),
        file_names: text_list(prop(a, "file_names"), MAX_LIST),
        file_hashes: text_list(prop(a, "file_hashes"), MAX_LIST),
        domains: text_list(prop(a, "domains"), MAX_LIST),
        urls: text_list(prop(a, "urls"), 200),
        emails: text_list(prop(a, "emails"), 200),
        ips: text_list(prop(a, "ips"), MAX_LIST),
        profiles: text_list(prop(a, "profiles"), 200),
        packages: list(prop(a, "packages"), MAX_PACKAGES, package),
        accessibility_services: text_list(prop(a, "accessibility_services"), 200),
        device_admins: text_list(prop(a, "device_admins"), 200),
        notification_listeners: text_list(prop(a, "notification_listeners"), 200),
        android_properties: text_list(prop(a, "android_properties"), 2000),
        posture: prop(a, "posture").truthy().then(|| posture(prop(a, "posture"))),
    };
    Ok(ScanSubmission { platform, source: source.to_owned(), device: Some(device), artifacts })
}
