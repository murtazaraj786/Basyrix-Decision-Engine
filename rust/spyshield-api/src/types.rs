//! What a device sends and what a scan finds: a port of `services/spyshield-api/src/types.ts`.
//!
//! Each type writes itself in the key order the TypeScript's object literals have, and leaves
//! out what `JSON.stringify` leaves out (`undefined`). `from_val` reads a value as the TypeScript
//! would use it after `JSON.parse`, without validating: validation is `validate.rs`.

use crate::val::{s, strs, Builder, Val};

fn text(value: &Val, key: &str) -> Option<String> {
    value.str_of(key).map(str::to_owned)
}

fn flag(value: &Val, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Val::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// A number as JavaScript writes it.
fn number(value: &Val, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Val::Num(text)) => Some(text.clone()),
        _ => None,
    }
}

fn texts(value: &Val, key: &str) -> Option<Vec<String>> {
    value.get(key).and_then(Val::as_arr).map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
}

fn list<T>(value: &Val, key: &str, read: impl Fn(&Val) -> Option<T>) -> Option<Vec<T>> {
    value.get(key).and_then(Val::as_arr).map(|items| items.iter().filter_map(read).collect())
}

/// `undefined`, `null`, or a value.
fn nullable<T>(value: &Val, key: &str, read: impl Fn(&Val) -> Option<T>) -> Option<Option<T>> {
    match value.get(key) {
        None => None,
        Some(Val::Null) => Some(None),
        Some(other) => read(other).map(Some),
    }
}

fn opt_strs(items: &Option<Vec<String>>) -> Option<Val> {
    items.as_ref().map(|items| strs(items.iter().map(String::as_str)))
}

fn opt_bool(value: Option<bool>) -> Option<Val> {
    value.map(Val::Bool)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Process {
    pub name: String,
    pub path: Option<String>,
}

/// An iOS shutdown.log "remaining client pid: N (path)" entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShutdownDelay {
    pub path: String,
    pub pid: Option<String>,
    pub count: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Crash {
    pub process: String,
    pub exception: Option<String>,
    pub ts: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PackageInfo {
    pub id: String,
    pub label: Option<String>,
    pub installer: Option<Option<String>>,
    pub system: Option<bool>,
    pub enabled: Option<bool>,
    /// Shown in the launcher. Spyware typically hides its icon after setup.
    pub launcher: Option<bool>,
    pub cert_sha1: Option<Vec<String>>,
    pub cert_sha256: Option<Vec<String>>,
    pub apk_sha256: Option<String>,
    pub permissions: Option<Vec<String>>,
    pub first_install: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Posture {
    pub rooted: Option<bool>,
    pub bootloader_unlocked: Option<bool>,
    pub selinux: Option<String>,
    pub adb_enabled: Option<bool>,
    pub developer_options: Option<bool>,
    pub unknown_sources: Option<bool>,
    pub play_protect: Option<Option<bool>>,
    pub lockdown_mode: Option<Option<bool>>,
}

/// Only indicator-relevant fields: never message contents, photos, contacts or raw logs.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Artifacts {
    pub processes: Option<Vec<Process>>,
    pub shutdown_delays: Option<Vec<ShutdownDelay>>,
    pub crashes: Option<Vec<Crash>>,
    pub file_paths: Option<Vec<String>>,
    pub file_names: Option<Vec<String>>,
    pub file_hashes: Option<Vec<String>>,
    pub domains: Option<Vec<String>>,
    pub urls: Option<Vec<String>>,
    pub emails: Option<Vec<String>>,
    pub ips: Option<Vec<String>>,
    pub profiles: Option<Vec<String>>,
    pub packages: Option<Vec<PackageInfo>>,
    pub accessibility_services: Option<Vec<String>>,
    pub device_admins: Option<Vec<String>>,
    pub notification_listeners: Option<Vec<String>>,
    pub android_properties: Option<Vec<String>>,
    pub posture: Option<Posture>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub model: Option<String>,
    pub manufacturer: Option<String>,
    pub os_version: Option<String>,
    pub build: Option<String>,
    pub security_patch: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScanSubmission {
    pub platform: String,
    pub source: String,
    pub device: Option<Device>,
    pub artifacts: Artifacts,
}

impl PackageInfo {
    pub fn from_val(v: &Val) -> Option<PackageInfo> {
        Some(PackageInfo {
            id: text(v, "id")?,
            label: text(v, "label"),
            installer: nullable(v, "installer", |i| i.as_str().map(str::to_owned)),
            system: flag(v, "system"),
            enabled: flag(v, "enabled"),
            launcher: flag(v, "launcher"),
            cert_sha1: texts(v, "cert_sha1"),
            cert_sha256: texts(v, "cert_sha256"),
            apk_sha256: text(v, "apk_sha256"),
            permissions: texts(v, "permissions"),
            first_install: text(v, "first_install"),
        })
    }

    pub fn to_val(&self) -> Val {
        Builder::new()
            .put("id", s(&self.id))
            .opt("label", self.label.as_deref().map(s))
            .opt("installer", self.installer.as_ref().map(|i| i.as_deref().map_or(Val::Null, s)))
            .opt("system", opt_bool(self.system))
            .opt("enabled", opt_bool(self.enabled))
            .opt("launcher", opt_bool(self.launcher))
            .opt("cert_sha1", opt_strs(&self.cert_sha1))
            .opt("cert_sha256", opt_strs(&self.cert_sha256))
            .opt("apk_sha256", self.apk_sha256.as_deref().map(s))
            .opt("permissions", opt_strs(&self.permissions))
            .opt("first_install", self.first_install.as_deref().map(s))
            .done()
    }
}

impl Posture {
    pub fn from_val(v: &Val) -> Posture {
        let tri = |key: &str| nullable(v, key, |b| if let Val::Bool(b) = b { Some(*b) } else { None });
        Posture {
            rooted: flag(v, "rooted"),
            bootloader_unlocked: flag(v, "bootloader_unlocked"),
            selinux: text(v, "selinux"),
            adb_enabled: flag(v, "adb_enabled"),
            developer_options: flag(v, "developer_options"),
            unknown_sources: flag(v, "unknown_sources"),
            play_protect: tri("play_protect"),
            lockdown_mode: tri("lockdown_mode"),
        }
    }

    pub fn to_val(&self) -> Val {
        let tri = |value: Option<Option<bool>>| value.map(|inner| inner.map_or(Val::Null, Val::Bool));
        Builder::new()
            .opt("rooted", opt_bool(self.rooted))
            .opt("bootloader_unlocked", opt_bool(self.bootloader_unlocked))
            .opt("selinux", self.selinux.as_deref().map(s))
            .opt("adb_enabled", opt_bool(self.adb_enabled))
            .opt("developer_options", opt_bool(self.developer_options))
            .opt("unknown_sources", opt_bool(self.unknown_sources))
            .opt("play_protect", tri(self.play_protect))
            .opt("lockdown_mode", tri(self.lockdown_mode))
            .done()
    }
}

impl Artifacts {
    pub fn from_val(v: &Val) -> Artifacts {
        Artifacts {
            processes: list(v, "processes", |p| Some(Process { name: text(p, "name")?, path: text(p, "path") })),
            shutdown_delays: list(v, "shutdown_delays", |d| {
                Some(ShutdownDelay { path: text(d, "path")?, pid: number(d, "pid"), count: number(d, "count") })
            }),
            crashes: list(v, "crashes", |c| {
                Some(Crash { process: text(c, "process")?, exception: text(c, "exception"), ts: text(c, "ts") })
            }),
            file_paths: texts(v, "file_paths"),
            file_names: texts(v, "file_names"),
            file_hashes: texts(v, "file_hashes"),
            domains: texts(v, "domains"),
            urls: texts(v, "urls"),
            emails: texts(v, "emails"),
            ips: texts(v, "ips"),
            profiles: texts(v, "profiles"),
            packages: list(v, "packages", PackageInfo::from_val),
            accessibility_services: texts(v, "accessibility_services"),
            device_admins: texts(v, "device_admins"),
            notification_listeners: texts(v, "notification_listeners"),
            android_properties: texts(v, "android_properties"),
            posture: v.get("posture").filter(|p| p.truthy()).map(Posture::from_val),
        }
    }

    pub fn to_val(&self) -> Val {
        let each = |items: &Option<Vec<Val>>| items.clone().map(Val::Arr);
        let processes = self
            .processes
            .as_ref()
            .map(|ps| ps.iter().map(|p| Builder::new().put("name", s(&p.name)).opt("path", p.path.as_deref().map(s)).done()).collect());
        let delays = self.shutdown_delays.as_ref().map(|ds| {
            ds.iter()
                .map(|d| {
                    Builder::new()
                        .put("path", s(&d.path))
                        .opt("pid", d.pid.clone().map(Val::Num))
                        .opt("count", d.count.clone().map(Val::Num))
                        .done()
                })
                .collect()
        });
        let crashes = self.crashes.as_ref().map(|cs| {
            cs.iter()
                .map(|c| {
                    Builder::new()
                        .put("process", s(&c.process))
                        .opt("exception", c.exception.as_deref().map(s))
                        .opt("ts", c.ts.as_deref().map(s))
                        .done()
                })
                .collect()
        });
        let packages = self.packages.as_ref().map(|ps| ps.iter().map(PackageInfo::to_val).collect());
        Builder::new()
            .opt("processes", each(&processes))
            .opt("shutdown_delays", each(&delays))
            .opt("crashes", each(&crashes))
            .opt("file_paths", opt_strs(&self.file_paths))
            .opt("file_names", opt_strs(&self.file_names))
            .opt("file_hashes", opt_strs(&self.file_hashes))
            .opt("domains", opt_strs(&self.domains))
            .opt("urls", opt_strs(&self.urls))
            .opt("emails", opt_strs(&self.emails))
            .opt("ips", opt_strs(&self.ips))
            .opt("profiles", opt_strs(&self.profiles))
            .opt("packages", each(&packages))
            .opt("accessibility_services", opt_strs(&self.accessibility_services))
            .opt("device_admins", opt_strs(&self.device_admins))
            .opt("notification_listeners", opt_strs(&self.notification_listeners))
            .opt("android_properties", opt_strs(&self.android_properties))
            .opt("posture", self.posture.as_ref().map(Posture::to_val))
            .done()
    }
}

impl Device {
    pub fn from_val(v: &Val) -> Device {
        Device {
            model: text(v, "model"),
            manufacturer: text(v, "manufacturer"),
            os_version: text(v, "os_version"),
            build: text(v, "build"),
            security_patch: text(v, "security_patch"),
            label: text(v, "label"),
        }
    }

    pub fn to_val(&self) -> Val {
        Builder::new()
            .opt("model", self.model.as_deref().map(s))
            .opt("manufacturer", self.manufacturer.as_deref().map(s))
            .opt("os_version", self.os_version.as_deref().map(s))
            .opt("build", self.build.as_deref().map(s))
            .opt("security_patch", self.security_patch.as_deref().map(s))
            .opt("label", self.label.as_deref().map(s))
            .done()
    }
}

impl ScanSubmission {
    pub fn from_val(v: &Val) -> Option<ScanSubmission> {
        Some(ScanSubmission {
            platform: text(v, "platform")?,
            source: text(v, "source")?,
            device: v.get("device").filter(|d| matches!(d, Val::Obj(_))).map(Device::from_val),
            artifacts: v.get("artifacts").map(Artifacts::from_val).unwrap_or_default(),
        })
    }
}

/// One piece of evidence: `{ type, value }`.
pub type Evidence = (String, String);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Finding {
    pub id: String,
    pub kind: String,
    pub severity: String,
    pub confidence: String,
    pub title: String,
    pub detail: String,
    pub feed: Option<String>,
    pub family: Option<String>,
    pub operator: Option<String>,
    pub category: Option<String>,
    pub evidence: Vec<Evidence>,
    pub remediation: Vec<String>,
    pub references: Option<Vec<String>>,
}

impl Finding {
    pub fn to_val(&self) -> Val {
        let evidence =
            self.evidence.iter().map(|(kind, value)| Val::Obj(vec![("type".to_owned(), s(kind)), ("value".to_owned(), s(value))]));
        Builder::new()
            .put("id", s(&self.id))
            .put("kind", s(&self.kind))
            .put("severity", s(&self.severity))
            .put("confidence", s(&self.confidence))
            .put("title", s(&self.title))
            .put("detail", s(&self.detail))
            .opt("feed", self.feed.as_deref().map(s))
            .opt("family", self.family.as_deref().map(s))
            .opt("operator", self.operator.as_deref().map(s))
            .opt("category", self.category.as_deref().map(s))
            .put("evidence", Val::Arr(evidence.collect()))
            .put("remediation", strs(self.remediation.iter().map(String::as_str)))
            .opt("references", opt_strs(&self.references))
            .done()
    }

    /// Reads a finding this code (either build of it) wrote.
    pub fn from_val(v: &Val) -> Finding {
        Finding {
            id: text(v, "id").unwrap_or_default(),
            kind: text(v, "kind").unwrap_or_default(),
            severity: text(v, "severity").unwrap_or_default(),
            confidence: text(v, "confidence").unwrap_or_default(),
            title: text(v, "title").unwrap_or_default(),
            detail: text(v, "detail").unwrap_or_default(),
            feed: text(v, "feed"),
            family: text(v, "family"),
            operator: text(v, "operator"),
            category: text(v, "category"),
            evidence: v
                .arr_of("evidence")
                .iter()
                .map(|e| (text(e, "type").unwrap_or_default(), text(e, "value").unwrap_or_default()))
                .collect(),
            remediation: texts(v, "remediation").unwrap_or_default(),
            references: texts(v, "references"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DetectionResult {
    pub verdict: &'static str,
    pub score: i64,
    pub findings: Vec<Finding>,
    pub summary: String,
    pub feeds_version: String,
    pub indicators_checked: usize,
}

impl DetectionResult {
    pub fn to_val(&self) -> Val {
        Val::Obj(vec![
            ("verdict".to_owned(), s(self.verdict)),
            ("score".to_owned(), Val::Num(self.score.to_string())),
            ("findings".to_owned(), Val::Arr(self.findings.iter().map(Finding::to_val).collect())),
            ("summary".to_owned(), s(&self.summary)),
            ("feeds_version".to_owned(), s(&self.feeds_version)),
            ("indicators_checked".to_owned(), Val::Num(self.indicators_checked.to_string())),
        ])
    }
}
