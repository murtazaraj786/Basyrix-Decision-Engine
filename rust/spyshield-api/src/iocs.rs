//! The in-memory IOC index every scan is matched against, and the feed store behind it: a port
//! of `services/spyshield-api/src/iocs.ts`.
//!
//! One D1 row per feed holds that feed's compact indicator set as JSON. Until a feed has been
//! refreshed into D1 the bundled snapshot stands in for it. The snapshot is the TypeScript
//! service's own file, compiled in as text and parsed on first use, never at module start.

use std::collections::HashMap;
use std::rc::Rc;

use basyrix_http::{Bind, Db, Fault, Object, Raw, Runtime};

use crate::catalog::{feeds, FeedDef};
use crate::js::{Host, Js};
use crate::stix::{normalize_ioc, CompactFeed};
use crate::text::{basename, js_cmp};
use crate::val::{obj, s, Val};

static SNAPSHOT_JSON: &str = include_str!("../../../services/spyshield-api/src/ioc-snapshot.json");

pub struct Snapshot {
    pub generated_at: String,
    pub feeds: Vec<(String, Rc<CompactFeed>)>,
}

impl Snapshot {
    pub fn feed(&self, id: &str) -> Option<&Rc<CompactFeed>> {
        self.feeds.iter().find(|(feed_id, _)| feed_id == id).map(|(_, feed)| feed)
    }
}

thread_local! {
    static SNAPSHOT: std::cell::OnceCell<Rc<Snapshot>> = const { std::cell::OnceCell::new() };
}

/// The bundled snapshot, parsed once per isolate.
pub fn snapshot() -> Rc<Snapshot> {
    SNAPSHOT.with(|cell| {
        Rc::clone(cell.get_or_init(|| {
            let value = Val::parse(SNAPSHOT_JSON).unwrap_or(Val::Null);
            let feeds = match value.get("feeds") {
                Some(Val::Obj(pairs)) => pairs.iter().map(|(id, feed)| (id.clone(), Rc::new(CompactFeed::from_val(feed)))).collect(),
                _ => Vec::new(),
            };
            Rc::new(Snapshot { generated_at: value.str_of("generated_at").unwrap_or("").to_owned(), feeds })
        }))
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct IocHit {
    /// Index into [`IocIndex::feeds`].
    pub feed: usize,
    pub family: String,
    pub watchware: bool,
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Copy)]
struct Entry {
    feed: usize,
    family: usize,
}

pub struct LoadedFeed {
    pub def: FeedDef,
    pub data: Rc<CompactFeed>,
    pub fetched_at: String,
    pub source: &'static str,
}

pub struct IocIndex {
    pub feeds: Vec<LoadedFeed>,
    pub version: String,
    pub total: usize,
    maps: HashMap<String, HashMap<String, Vec<Entry>>>,
    /// Feed-side file paths that end in "/" are directory indicators: anything beneath matches.
    dir_paths: Vec<(String, Entry)>,
}

impl IocIndex {
    pub fn new(feeds: Vec<LoadedFeed>, version: String) -> IocIndex {
        let mut maps: HashMap<String, HashMap<String, Vec<Entry>>> = HashMap::new();
        let mut dir_paths = Vec::new();
        let mut total = 0;
        for (feed_index, feed) in feeds.iter().enumerate() {
            for (kind, values) in &feed.data.iocs {
                let map = maps.entry(kind.clone()).or_default();
                for (value, family) in values {
                    let entry = Entry { feed: feed_index, family: *family };
                    map.entry(value.clone()).or_default().push(entry);
                    if kind == "file_path" && value.ends_with('/') {
                        dir_paths.push((value.clone(), entry));
                    }
                    total += 1;
                }
            }
        }
        IocIndex { feeds, version, total, maps, dir_paths }
    }

    fn hits(&self, kind: &str, value: &str, entries: &[Entry], out: &mut Vec<IocHit>) {
        for entry in entries {
            let feed = &self.feeds[entry.feed];
            let family = feed.data.families.get(entry.family).or_else(|| feed.data.families.first());
            out.push(IocHit {
                feed: entry.feed,
                family: family.map_or_else(|| feed.def.name.clone(), |f| f.name.clone()),
                watchware: family.is_some_and(|f| f.watchware),
                kind: kind.to_owned(),
                value: value.to_owned(),
            });
        }
    }

    pub fn lookup<J: Js>(&self, js: &J, kind: &str, raw: &str, out: &mut Vec<IocHit>) {
        let value = normalize_ioc(js, kind, raw);
        if value.is_empty() {
            return;
        }
        if let Some(entries) = self.maps.get(kind).and_then(|map| map.get(&value)) {
            self.hits(kind, &value, entries, out);
        }
    }

    /// Exact host, then each parent domain (a.b.evil.com, b.evil.com, evil.com). Never the bare
    /// TLD: a single-label "domain" in a feed would otherwise match half the internet.
    pub fn lookup_domain<J: Js>(&self, js: &J, raw: &str, out: &mut Vec<IocHit>) {
        let host = normalize_ioc(js, "domain", raw);
        let labels: Vec<&str> = host.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            self.lookup(js, "domain", &labels[start..].join("."), out);
        }
    }

    /// A full on-device path: exact path indicators, directory indicators it sits beneath, and
    /// file-name indicators matching its basename.
    pub fn lookup_path<J: Js>(&self, js: &J, path: &str, out: &mut Vec<IocHit>) {
        self.lookup(js, "file_path", path, out);
        for (prefix, entry) in &self.dir_paths {
            if path.starts_with(prefix.as_str()) && path != prefix {
                self.hits("file_path", prefix, &[*entry], out);
            }
        }
        if let Some(base) = basename(path) {
            self.lookup(js, "file_name", base, out);
        }
    }

    pub fn feed_summary(&self) -> Val {
        Val::Arr(
            self.feeds
                .iter()
                .map(|f| {
                    obj([
                        ("id", s(&f.def.id)),
                        ("name", s(&f.def.name)),
                        ("operator", f.def.operator.as_deref().map_or(Val::Null, s)),
                        ("category", s(&f.def.category)),
                        ("indicators", f.data.count.clone()),
                        ("fetched_at", s(&f.fetched_at)),
                        ("source", s(f.source)),
                    ])
                })
                .collect(),
        )
    }
}

pub const FEED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS feeds (\n  feed_id TEXT PRIMARY KEY, name TEXT NOT NULL, operator TEXT, category TEXT NOT NULL, url TEXT NOT NULL,\n  references_json TEXT NOT NULL DEFAULT '[]', data TEXT NOT NULL, count INTEGER NOT NULL, fetched_at TEXT NOT NULL)";

/// A column as the string JavaScript would interpolate, when it is a non-empty string.
pub fn column(row: &Object, name: &str) -> Option<String> {
    row.get(name).and_then(Raw::decode_string).filter(|text| !text.is_empty())
}

pub async fn load_index<H: Host>(h: &H) -> Result<Rc<IocIndex>, Fault> {
    let db = h.db();
    db.run(FEED_SCHEMA, &[]).await?;
    let stamps = db.all("SELECT feed_id, fetched_at FROM feeds", &[]).await?;
    let snapshot = snapshot();
    let mut marks: Vec<String> = stamps
        .iter()
        .map(|row| format!("{}@{}", column(row, "feed_id").unwrap_or_default(), column(row, "fetched_at").unwrap_or_default()))
        .collect();
    marks.sort_by(|a, b| js_cmp(a, b));
    let version = std::iter::once(snapshot.generated_at.clone()).chain(marks).collect::<Vec<_>>().join("|");
    if let Some(cached) = h.isolate().index.borrow().as_ref().filter(|cached| cached.version == version) {
        return Ok(Rc::clone(cached));
    }

    let rows = if stamps.is_empty() { Vec::new() } else { db.all("SELECT * FROM feeds", &[]).await? };
    // new Map(rows.map((r) => [r.feed_id, r])): insertion order, the last row for an id wins.
    let mut live: Vec<(String, Object)> = Vec::new();
    for row in rows {
        let id = column(&row, "feed_id").unwrap_or_default();
        match live.iter_mut().find(|(key, _)| *key == id) {
            Some(entry) => entry.1 = row,
            None => live.push((id, row)),
        }
    }
    let parse = |row: &Object| -> Result<Option<Rc<CompactFeed>>, Fault> {
        match column(row, "data") {
            None => Ok(None),
            Some(text) => {
                Val::parse(&text).map(|v| Some(Rc::new(CompactFeed::from_val(&v)))).ok_or_else(|| Fault::new("feeds.data is not JSON"))
            }
        }
    };

    let mut loaded = Vec::new();
    for def in feeds() {
        let position = live.iter().position(|(id, _)| *id == def.id);
        let bundled = snapshot.feed(&def.id);
        if let (Some(_), Some(data)) = (&def.bundled, bundled) {
            // Transcribed feeds are only ever updated by a deploy, so the build's copy is
            // authoritative.
            loaded.push(LoadedFeed {
                def: def.clone(),
                data: Rc::clone(data),
                fetched_at: snapshot.generated_at.clone(),
                source: "snapshot",
            });
            if let Some(position) = position {
                live.remove(position);
            }
            continue;
        }
        if let Some(position) = position {
            if let Some(data) = parse(&live[position].1)? {
                let fetched_at = column(&live[position].1, "fetched_at").unwrap_or_default();
                loaded.push(LoadedFeed { def: def.clone(), data, fetched_at, source: "live" });
                live.remove(position);
                continue;
            }
        }
        if let Some(data) = bundled {
            loaded.push(LoadedFeed {
                def: def.clone(),
                data: Rc::clone(data),
                fetched_at: snapshot.generated_at.clone(),
                source: "snapshot",
            });
        }
    }
    // Feeds discovered from MVT's index after this build exist only in D1.
    for (id, row) in &live {
        let Some(data) = parse(row)? else { continue };
        let references = column(row, "references_json").and_then(|text| Val::parse(&text)).unwrap_or(Val::Arr(Vec::new()));
        let def = FeedDef {
            id: id.clone(),
            name: column(row, "name").unwrap_or_default(),
            operator: column(row, "operator"),
            category: column(row, "category").unwrap_or_default(),
            url: column(row, "url").unwrap_or_default(),
            references: references.as_arr().unwrap_or(&[]).iter().filter_map(|r| r.as_str().map(str::to_owned)).collect(),
            bundled: None,
        };
        loaded.push(LoadedFeed { def, data, fetched_at: column(row, "fetched_at").unwrap_or_default(), source: "live" });
    }

    let index = Rc::new(IocIndex::new(loaded, version));
    *h.isolate().index.borrow_mut() = Some(Rc::clone(&index));
    Ok(index)
}

pub async fn save_feed<H: Host>(h: &H, def: &FeedDef, data: &CompactFeed) -> Result<(), Fault> {
    let db = h.db();
    db.run(FEED_SCHEMA, &[]).await?;
    let references = Val::Arr(def.references.iter().map(s).collect());
    db.run(
        "INSERT INTO feeds (feed_id, name, operator, category, url, references_json, data, count, fetched_at)\n       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)\n       ON CONFLICT(feed_id) DO UPDATE SET name = excluded.name, operator = excluded.operator, category = excluded.category,\n         url = excluded.url, references_json = excluded.references_json, data = excluded.data, count = excluded.count,\n         fetched_at = excluded.fetched_at",
        &[
            Bind::text(&def.id),
            Bind::text(&def.name),
            def.operator.as_deref().map_or(Bind::Json(Raw::null()), Bind::text),
            Bind::text(&def.category),
            Bind::text(&def.url),
            Bind::text(references.to_json()),
            Bind::text(data.to_val().to_json()),
            Bind::Json(Raw::trusted(data.count.to_json())),
            Bind::text(h.js().now_iso()),
        ],
    )
    .await
}
