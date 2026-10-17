/**
 * The threat-intel feeds Basyrix Shield matches against. Every one is a public STIX2 bundle published
 * by the researchers who attributed the campaign (Amnesty Tech, Citizen Lab, Kaspersky, Lookout,
 * Google TAG, ECHAP, ...), indexed by the Mobile Verification Toolkit project at
 * https://github.com/mvt-project/mvt-indicators/blob/main/indicators.yaml. Basyrix Shield never
 * invents indicators -- it only matches what those investigations published.
 *
 * Dependency-free on purpose: scripts/build-ioc-snapshot.ts imports this file directly with
 * `node --experimental-strip-types`, outside the Worker bundle.
 *
 * `category` is how Basyrix Shield explains a hit to a non-expert, and it is deliberately conservative:
 * only feeds whose own source attributes the operator get "mercenary" / "state" / "apt". Anything
 * we haven't verified is "surveillanceware" -- naming the wrong government in a report sent to a
 * frightened person is worse than naming none.
 *
 * A few campaigns are published only as indicator tables in a report, with no STIX bundle anyone
 * maintains. Those are transcribed verbatim into `feeds/*.stix2` in this service (`bundled`), with
 * the report as the reference, and ship in the snapshot. Nothing in them is inferred: every value
 * is one the named researchers published.
 */
export type Category =
  | "mercenary" // commercial spyware sold to governments (NSO, Intellexa, QuaDream, Candiru ...)
  | "state" // tooling attributed to a specific state's police/security service
  | "apt" // state-grade intrusion set / exploit chain
  | "forensic" // lawful-access extraction tooling (e.g. Cellebrite)
  | "surveillanceware" // surveillance implant, operator not attributed here
  | "commodity" // criminal RAT / banking trojan
  | "stalkerware" // covert consumer spyware
  | "monitoring" // overt "watchware" / parental-control apps
  | "adtech"; // ad-serving / profiling infrastructure used to pick spyware targets (contact is not infection)

export interface FeedDefinition {
  id: string;
  name: string;
  /** Who is generally reported to make/operate it, when the source says so. */
  operator?: string;
  category: Category;
  url: string;
  references: string[];
  /** File under services/spyshield-api/feeds/ when the feed is transcribed from a report rather
   * than fetched. Bundled feeds ship in the snapshot and are skipped by the runtime refresh. */
  bundled?: string;
}

const raw = (owner: string, repo: string, branch: string, path: string) =>
  `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${path}`;

/** The family free accounts see in full. Everything else is detected for everyone, but only
 * described in detail on a paid plan -- see entitlements.ts. */
export const FREE_FEED_IDS = ["pegasus"] as const;

export const FEEDS: FeedDefinition[] = [
  {
    id: "pegasus",
    name: "Pegasus",
    operator: "NSO Group",
    category: "mercenary",
    url: raw("AmnestyTech", "investigations", "master", "2021-07-18_nso/pegasus.stix2"),
    references: ["https://www.amnesty.org/en/latest/research/2021/07/forensic-methodology-report-how-to-catch-nso-groups-pegasus/"],
  },
  {
    id: "predator",
    name: "Predator",
    operator: "Intellexa / Cytrox",
    category: "mercenary",
    url: raw("mvt-project", "mvt-indicators", "main", "intellexa_predator/predator.stix2"),
    references: [
      "https://citizenlab.ca/2021/12/pegasus-vs-predator-dissidents-doubly-infected-iphone-reveals-cytrox-mercenary-spyware/",
      "https://blog.talosintelligence.com/mercenary-intellexa-predator/",
    ],
  },
  {
    id: "rcs_lab",
    name: "Hermit (RCS Lab)",
    operator: "RCS Lab",
    category: "mercenary",
    url: raw("mvt-project", "mvt-indicators", "main", "2022-06-23_rcs_lab/rcs.stix2"),
    references: ["https://blog.google/threat-analysis-group/italian-spyware-vendor-targets-users-in-italy-and-kazakhstan/"],
  },
  {
    id: "mercenary_android_campaign",
    name: "Mercenary Android campaign (2023)",
    category: "mercenary",
    url: raw("AmnestyTech", "investigations", "master", "2023-03-29_android_campaign/malware.stix2"),
    references: ["https://www.amnesty.org/en/latest/news/2023/03/new-android-hacking-campaign-linked-to-mercenary-spyware-company/"],
  },
  {
    id: "kingspawn",
    name: "KingsPawn",
    operator: "QuaDream",
    category: "mercenary",
    url: raw("mvt-project", "mvt-indicators", "main", "2023-04-11_quadream/kingspawn.stix2"),
    references: ["https://citizenlab.ca/2023/04/spyware-vendor-quadream-exploits-victims-customers/"],
  },
  {
    id: "candiru",
    name: "DevilsTongue",
    operator: "Candiru",
    category: "mercenary",
    url: raw("mvt-project", "mvt-indicators", "main", "candiru/candiru.stix2"),
    references: ["https://citizenlab.ca/2021/07/hooking-candiru-another-mercenary-spyware-vendor-comes-into-focus/"],
  },
  {
    id: "wintego_helios",
    name: "Helios",
    operator: "Wintego",
    category: "mercenary",
    url: raw("AmnestyTech", "investigations", "master", "2024-05-02_wintego_helios/wintego_helios.stix2"),
    references: ["https://securitylab.amnesty.org/latest/2024/05/a-web-of-surveillance/"],
  },
  {
    id: "triangulation",
    name: "Operation Triangulation",
    category: "apt",
    url: raw("mvt-project", "mvt-indicators", "main", "2023-06_01_operation_triangulation/operation_triangulation.stix2"),
    references: ["https://securelist.com/operation-triangulation/109842/"],
  },
  {
    id: "wyrmspy_dragonegg",
    name: "WyrmSpy / DragonEgg",
    operator: "APT41",
    category: "apt",
    url: raw("mvt-project", "mvt-indicators", "main", "2023-07-25_wyrmspy_dragonegg/wyrmspy_dragonegg.stix2"),
    references: ["https://www.lookout.com/threat-intelligence/article/wyrmspy-dragonegg-surveillanceware-apt41"],
  },
  {
    id: "novispy",
    name: "NoviSpy",
    operator: "Serbian authorities (per Amnesty)",
    category: "state",
    url: raw("AmnestyTech", "investigations", "master", "2024-12-16_serbia_novispy/novispy.stix2"),
    references: ["https://securitylab.amnesty.org/latest/2024/12/serbia-a-digital-prison-spyware-and-cellebrite-used-on-journalists-and-activists/"],
  },
  {
    id: "eaglemsgspy",
    name: "EagleMsgSpy",
    operator: "Chinese public security (per Lookout)",
    category: "state",
    url: raw("mvt-project", "mvt-indicators", "main", "2024-12-25_eaglemsgspy/eaglemsgspy.stix2"),
    references: ["https://www.lookout.com/threat-intelligence/article/eaglemsgspy-chinese-police-surveillance-tool"],
  },
  {
    id: "cellebrite",
    name: "Cellebrite extraction",
    operator: "Cellebrite",
    category: "forensic",
    url: raw("mvt-project", "mvt-indicators", "main", "cellebrite/cellebrite.stix2"),
    references: ["https://securitylab.amnesty.org/latest/2024/12/serbia-a-digital-prison-spyware-and-cellebrite-used-on-journalists-and-activists/"],
  },
  {
    id: "residentbat",
    name: "ResidentBat",
    category: "surveillanceware",
    url: raw("mvt-project", "mvt-indicators", "main", "ResidentBat/residentbat.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  {
    id: "darksword",
    name: "DarkSword",
    category: "surveillanceware",
    url: raw("mvt-project", "mvt-indicators", "main", "2026-03-30_darksword/darksword.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  {
    id: "coruna",
    name: "Coruna",
    category: "surveillanceware",
    url: raw("mvt-project", "mvt-indicators", "main", "2026-03-03_coruna_cryptowaters/coruna.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  {
    id: "morpheus",
    name: "Morpheus",
    category: "surveillanceware",
    url: raw("mvt-project", "mvt-indicators", "main", "2026-04-23_ips_morpheus/morpheus.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  {
    id: "spyrtacus",
    name: "Spyrtacus",
    category: "surveillanceware",
    url: raw("mvt-project", "mvt-indicators", "main", "2026-04-09_sio_spyrtacus/spyrtacus.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  {
    id: "btmob",
    name: "BTMOB",
    category: "commodity",
    url: raw("mvt-project", "mvt-indicators", "main", "2026-05-26_btmob/btmob.stix2"),
    references: ["https://github.com/mvt-project/mvt-indicators"],
  },
  // AdFection (Citizen Lab + Confiant, 2026-10-15): zero-click spyware delivered through targeted
  // ads bought via Discover-Tech's Controlium platform. Neither report ships a STIX bundle, so the
  // indicator tables are transcribed into feeds/. Split three ways on purpose: Candiru and Bindecy
  // infrastructure means the phone talked to spyware servers; Discover-Tech's ad servers reached
  // millions of ordinary phones (about 10M ads a day) and only mean the phone was in the targeting
  // funnel, so they get their own "adtech" category and are never reported as an infection.
  {
    id: "adfection_candiru",
    name: "Candiru (AdFection)",
    operator: "Candiru / Integrity Labs",
    category: "mercenary",
    url: "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/",
    bundled: "adfection-candiru.stix2",
    references: [
      "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/",
      "https://blog.confiant.com/p/adint-weaponized-ad-tech-for-zero-click-spyware-and-mass-identity-vacuuming",
    ],
  },
  {
    id: "adfection_bindecy",
    name: "Bindecy",
    operator: "Bindecy",
    category: "mercenary",
    url: "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/",
    bundled: "adfection-bindecy.stix2",
    references: ["https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/"],
  },
  {
    id: "adfection_adtech",
    name: "Discover-Tech ad targeting",
    operator: "Discover-Tech (Controlium)",
    category: "adtech",
    url: "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/",
    bundled: "adfection-adtech.stix2",
    references: [
      "https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/",
      "https://blog.confiant.com/p/adint-weaponized-ad-tech-for-zero-click-spyware-and-mass-identity-vacuuming",
    ],
  },
  {
    id: "stalkerware",
    name: "Stalkerware & watchware",
    category: "stalkerware",
    url: raw("AssoEchap", "stalkerware-indicators", "master", "generated/stalkerware.stix2"),
    references: ["https://github.com/AssoEchap/stalkerware-indicators"],
  },
];

export const MVT_INDEX_URL = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml";

/**
 * Picks up feeds MVT adds after this file was written, so a new campaign is covered on the next
 * refresh without a deploy. indicators.yaml is a flat, regular list, so a line parser is enough --
 * pulling a YAML library into the Worker for this would be all cost. Unknown feeds get the
 * conservative "surveillanceware" category until someone reviews and adds them above.
 */
export function discoverFeeds(indexYaml: string, known: FeedDefinition[] = FEEDS): FeedDefinition[] {
  const knownUrls = new Set(known.map((f) => f.url));
  const found: FeedDefinition[] = [];
  let current: Record<string, string> = {};
  const flush = () => {
    const { name, owner, repo, branch, path } = current;
    if (name && owner && repo && branch && path) {
      const url = raw(owner, repo, branch, path);
      if (!knownUrls.has(url)) {
        const id = path.replace(/\.stix2$/, "").split("/").pop()!.toLowerCase().replace(/[^a-z0-9]+/g, "_");
        found.push({ id: `mvt_${id}`, name: name.replace(/ Indicators of Compromise$/i, ""), category: "surveillanceware", url, references: [] });
        knownUrls.add(url);
      }
    }
    current = {};
  };
  for (const line of indexYaml.split(/\r?\n/)) {
    if (/^\s*-\s*$/.test(line)) flush();
    const m = line.match(/^\s*(name|owner|repo|branch|path):\s*(.+?)\s*$/);
    if (m) current[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  flush();
  return found;
}
