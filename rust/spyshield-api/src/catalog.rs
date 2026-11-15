//! The threat-intel feeds Basyrix Shield matches against: a port of
//! `services/spyshield-api/src/feed-catalog.ts`. See that file for where each feed comes from and
//! why its category is what it is. `tests/vectors.rs` checks this table against the TypeScript's.

use std::collections::HashSet;
use std::sync::OnceLock;

use crate::text::{is_js_line_terminator, is_js_whitespace, js_lines, underscore_runs};
use crate::val::{s, strs, Builder, Val};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedDef {
    pub id: String,
    pub name: String,
    /// Who is generally reported to make or operate it, when the source says so.
    pub operator: Option<String>,
    pub category: String,
    pub url: String,
    pub references: Vec<String>,
    /// File under services/spyshield-api/feeds/ when the feed is transcribed from a report.
    /// Bundled feeds ship in the snapshot and are skipped by the runtime refresh.
    pub bundled: Option<String>,
}

impl FeedDef {
    pub fn to_val(&self) -> Val {
        Builder::new()
            .put("id", s(&self.id))
            .put("name", s(&self.name))
            .opt("operator", self.operator.as_deref().map(s))
            .put("category", s(&self.category))
            .put("url", s(&self.url))
            .opt("bundled", self.bundled.as_deref().map(s))
            .put("references", strs(self.references.iter().map(String::as_str)))
            .done()
    }
}

fn raw(owner: &str, repo: &str, branch: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}")
}

/// The family free accounts see in full.
pub const FREE_FEED_IDS: [&str; 1] = ["pegasus"];

pub const MVT_INDEX_URL: &str = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml";

const MVT: (&str, &str, &str) = ("mvt-project", "mvt-indicators", "main");
const AMNESTY: (&str, &str, &str) = ("AmnestyTech", "investigations", "master");
const MVT_HOME: &str = "https://github.com/mvt-project/mvt-indicators";
const CITIZENLAB_ADFECTION: &str = "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/";
const CONFIANT_ADFECTION: &str = "https://blog.confiant.com/p/adint-weaponized-ad-tech-for-zero-click-spyware-and-mass-identity-vacuuming";
const SERBIA: &str =
    "https://securitylab.amnesty.org/latest/2024/12/serbia-a-digital-prison-spyware-and-cellebrite-used-on-journalists-and-activists/";

fn fetched(
    id: &str,
    name: &str,
    operator: Option<&str>,
    category: &str,
    repo: (&str, &str, &str),
    path: &str,
    references: &[&str],
) -> FeedDef {
    FeedDef {
        id: id.to_owned(),
        name: name.to_owned(),
        operator: operator.map(str::to_owned),
        category: category.to_owned(),
        url: raw(repo.0, repo.1, repo.2, path),
        references: references.iter().map(|r| (*r).to_owned()).collect(),
        bundled: None,
    }
}

fn bundled(id: &str, name: &str, operator: &str, category: &str, file: &str, references: &[&str]) -> FeedDef {
    FeedDef {
        id: id.to_owned(),
        name: name.to_owned(),
        operator: Some(operator.to_owned()),
        category: category.to_owned(),
        url: CITIZENLAB_ADFECTION.to_owned(),
        references: references.iter().map(|r| (*r).to_owned()).collect(),
        bundled: Some(file.to_owned()),
    }
}

/// `FEEDS`, in the TypeScript's order.
pub fn feeds() -> &'static [FeedDef] {
    static FEEDS: OnceLock<Vec<FeedDef>> = OnceLock::new();
    FEEDS.get_or_init(|| {
        vec![
            fetched(
                "pegasus",
                "Pegasus",
                Some("NSO Group"),
                "mercenary",
                AMNESTY,
                "2021-07-18_nso/pegasus.stix2",
                &["https://www.amnesty.org/en/latest/research/2021/07/forensic-methodology-report-how-to-catch-nso-groups-pegasus/"],
            ),
            fetched(
                "predator",
                "Predator",
                Some("Intellexa / Cytrox"),
                "mercenary",
                MVT,
                "intellexa_predator/predator.stix2",
                &[
                    "https://citizenlab.ca/2021/12/pegasus-vs-predator-dissidents-doubly-infected-iphone-reveals-cytrox-mercenary-spyware/",
                    "https://blog.talosintelligence.com/mercenary-intellexa-predator/",
                ],
            ),
            fetched(
                "rcs_lab",
                "Hermit (RCS Lab)",
                Some("RCS Lab"),
                "mercenary",
                MVT,
                "2022-06-23_rcs_lab/rcs.stix2",
                &["https://blog.google/threat-analysis-group/italian-spyware-vendor-targets-users-in-italy-and-kazakhstan/"],
            ),
            fetched(
                "mercenary_android_campaign",
                "Mercenary Android campaign (2023)",
                None,
                "mercenary",
                AMNESTY,
                "2023-03-29_android_campaign/malware.stix2",
                &["https://www.amnesty.org/en/latest/news/2023/03/new-android-hacking-campaign-linked-to-mercenary-spyware-company/"],
            ),
            fetched(
                "kingspawn",
                "KingsPawn",
                Some("QuaDream"),
                "mercenary",
                MVT,
                "2023-04-11_quadream/kingspawn.stix2",
                &["https://citizenlab.ca/2023/04/spyware-vendor-quadream-exploits-victims-customers/"],
            ),
            fetched(
                "candiru",
                "DevilsTongue",
                Some("Candiru"),
                "mercenary",
                MVT,
                "candiru/candiru.stix2",
                &["https://citizenlab.ca/2021/07/hooking-candiru-another-mercenary-spyware-vendor-comes-into-focus/"],
            ),
            fetched(
                "wintego_helios",
                "Helios",
                Some("Wintego"),
                "mercenary",
                AMNESTY,
                "2024-05-02_wintego_helios/wintego_helios.stix2",
                &["https://securitylab.amnesty.org/latest/2024/05/a-web-of-surveillance/"],
            ),
            fetched(
                "triangulation",
                "Operation Triangulation",
                None,
                "apt",
                MVT,
                "2023-06_01_operation_triangulation/operation_triangulation.stix2",
                &["https://securelist.com/operation-triangulation/109842/"],
            ),
            fetched(
                "wyrmspy_dragonegg",
                "WyrmSpy / DragonEgg",
                Some("APT41"),
                "apt",
                MVT,
                "2023-07-25_wyrmspy_dragonegg/wyrmspy_dragonegg.stix2",
                &["https://www.lookout.com/threat-intelligence/article/wyrmspy-dragonegg-surveillanceware-apt41"],
            ),
            fetched(
                "novispy",
                "NoviSpy",
                Some("Serbian authorities (per Amnesty)"),
                "state",
                AMNESTY,
                "2024-12-16_serbia_novispy/novispy.stix2",
                &[SERBIA],
            ),
            fetched(
                "eaglemsgspy",
                "EagleMsgSpy",
                Some("Chinese public security (per Lookout)"),
                "state",
                MVT,
                "2024-12-25_eaglemsgspy/eaglemsgspy.stix2",
                &["https://www.lookout.com/threat-intelligence/article/eaglemsgspy-chinese-police-surveillance-tool"],
            ),
            fetched("cellebrite", "Cellebrite extraction", Some("Cellebrite"), "forensic", MVT, "cellebrite/cellebrite.stix2", &[SERBIA]),
            fetched("residentbat", "ResidentBat", None, "surveillanceware", MVT, "ResidentBat/residentbat.stix2", &[MVT_HOME]),
            fetched("darksword", "DarkSword", None, "surveillanceware", MVT, "2026-03-30_darksword/darksword.stix2", &[MVT_HOME]),
            fetched("coruna", "Coruna", None, "surveillanceware", MVT, "2026-03-03_coruna_cryptowaters/coruna.stix2", &[MVT_HOME]),
            fetched("morpheus", "Morpheus", None, "surveillanceware", MVT, "2026-04-23_ips_morpheus/morpheus.stix2", &[MVT_HOME]),
            fetched("spyrtacus", "Spyrtacus", None, "surveillanceware", MVT, "2026-04-09_sio_spyrtacus/spyrtacus.stix2", &[MVT_HOME]),
            fetched("btmob", "BTMOB", None, "commodity", MVT, "2026-05-26_btmob/btmob.stix2", &[MVT_HOME]),
            // AdFection (Citizen Lab + Confiant, 2026-10-15): transcribed from the reports, and
            // split three ways on purpose. See feed-catalog.ts.
            bundled(
                "adfection_candiru",
                "Candiru (AdFection)",
                "Candiru / Integrity Labs",
                "mercenary",
                "adfection-candiru.stix2",
                &[CITIZENLAB_ADFECTION, CONFIANT_ADFECTION],
            ),
            bundled("adfection_bindecy", "Bindecy", "Bindecy", "mercenary", "adfection-bindecy.stix2", &[CITIZENLAB_ADFECTION]),
            bundled(
                "adfection_adtech",
                "Discover-Tech ad targeting",
                "Discover-Tech (Controlium)",
                "adtech",
                "adfection-adtech.stix2",
                &[CITIZENLAB_ADFECTION, CONFIANT_ADFECTION],
            ),
            fetched(
                "stalkerware",
                "Stalkerware & watchware",
                None,
                "stalkerware",
                ("AssoEchap", "stalkerware-indicators", "master"),
                "generated/stalkerware.stix2",
                &["https://github.com/AssoEchap/stalkerware-indicators"],
            ),
        ]
    })
}

/// `line.match(/^\s*(name|owner|repo|branch|path):\s*(.+?)\s*$/)`: the key and the value.
fn key_value(line: &str) -> Option<(&'static str, &str)> {
    let rest = line.trim_start_matches(is_js_whitespace);
    let (key, after) =
        ["name", "owner", "repo", "branch", "path"].into_iter().find_map(|key| Some((key, rest.strip_prefix(key)?.strip_prefix(':')?)))?;
    // `.` does not match a line terminator, and the value is the shortest run that leaves only
    // whitespace behind it.
    let value = after.trim_matches(is_js_whitespace);
    if !value.is_empty() {
        return (!value.chars().any(is_js_line_terminator)).then_some((key, value));
    }
    // Only whitespace after the colon: `\s*` gives back its last character that `.` can match.
    let (index, c) = after.char_indices().rfind(|(_, c)| !is_js_line_terminator(*c))?;
    Some((key, &after[index..index + c.len_utf8()]))
}

/// `value.replace(/^["']|["']$/g, "")`.
fn unquote(value: &str) -> &str {
    let quote = |c: char| c == '"' || c == '\'';
    let value = value.strip_prefix(quote).unwrap_or(value);
    value.strip_suffix(quote).unwrap_or(value)
}

/// `name.replace(/ Indicators of Compromise$/i, "")`.
fn strip_ioc_suffix(name: &str) -> &str {
    const SUFFIX: &str = " indicators of compromise";
    match name.len().checked_sub(SUFFIX.len()) {
        Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(SUFFIX) => &name[..at],
        _ => name,
    }
}

/// Picks up feeds MVT adds after this build, from its flat `indicators.yaml`. A port of
/// `discoverFeeds`; `lower` is `String.prototype.toLowerCase`.
pub fn discover_feeds(index_yaml: &str, known: &[FeedDef], lower: &dyn Fn(&str) -> String) -> Vec<FeedDef> {
    let mut known_urls: HashSet<String> = known.iter().map(|f| f.url.clone()).collect();
    let mut found = Vec::new();
    let mut current: [Option<String>; 5] = Default::default();
    const KEYS: [&str; 5] = ["name", "owner", "repo", "branch", "path"];
    let mut flush = |current: &mut [Option<String>; 5]| {
        let taken = std::mem::take(current);
        let [Some(name), Some(owner), Some(repo), Some(branch), Some(path)] = taken else { return };
        if [&name, &owner, &repo, &branch, &path].iter().any(|v| v.is_empty()) {
            return;
        }
        let url = raw(&owner, &repo, &branch, &path);
        if known_urls.contains(&url) {
            return;
        }
        let stem = path.strip_suffix(".stix2").unwrap_or(&path);
        let id = underscore_runs(&lower(stem.rsplit('/').next().unwrap_or("")));
        found.push(FeedDef {
            id: format!("mvt_{id}"),
            name: strip_ioc_suffix(&name).to_owned(),
            operator: None,
            category: "surveillanceware".to_owned(),
            url: url.clone(),
            references: Vec::new(),
            bundled: None,
        });
        known_urls.insert(url);
    };
    for line in js_lines(index_yaml) {
        // /^\s*-\s*$/
        let trimmed = line.trim_matches(is_js_whitespace);
        if trimmed == "-" {
            flush(&mut current);
        }
        if let Some((key, value)) = key_value(line) {
            let slot = KEYS.iter().position(|k| *k == key).unwrap_or(0);
            current[slot] = Some(unquote(value).to_owned());
        }
    }
    flush(&mut current);
    found
}
