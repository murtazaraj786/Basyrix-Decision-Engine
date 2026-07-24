import { Suspense, lazy, useEffect, useMemo, useState } from "react";

const SocMap = lazy(() => import("./components/SocMap").then((m) => ({ default: m.SocMap })));
const SocGlobe = lazy(() => import("./components/SocGlobe").then((m) => ({ default: m.SocGlobe })));

type FeedItem = {
  id: string;
  indicatorId: string;
  source: string;
  feedSource: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  minutesAgo: number;
  region: string;
  lat: number;
  lng: number;
};

type CouncilReview = {
  id: string;
  indicator_id: string;
  synthesis: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  created_at: string;
};

type BackendIndicator = {
  id: string;
  value: string;
  indicator_type: string;
  threat_level: string;
  confidence: number;
  source: string;
  feed_source: string | null;
  region: string | null;
  first_seen: string | null;
  last_seen: string | null;
};

type BackendSummary = {
  total_events: number;
  active_threats: number;
  high_severity_alerts: number;
  open_incidents: number;
  assets_at_risk: number;
  workflow_runs: number;
  workflow_failures: number;
};

type BackendFeedStatus = {
  scheduler_enabled: boolean;
  interval_seconds: number | null;
  last_sync_started_at: string | null;
  last_sync_completed_at: string | null;
  last_sync_upserts: number | null;
  next_scheduled_run_at: string | null;
  last_error: string | null;
};

type BackendSandboxStatus = {
  configured: boolean;
  provider: string;
  base_url: string | null;
  healthy: boolean;
  detail: string | null;
};

type BackendSandboxJob = {
  sandbox_job_id: string;
  customer_id: string;
  submitted_by: string;
  submitted_at: string | null;
  artefact_type: string;
  artefact_name?: string | null;
  url: string | null;
  source_case_id?: string | null;
  status: string;
  verdict: string | null;
  risk_score: number | null;
  environment_profile?: string | null;
  network_profile?: string | null;
  report_url: string | null;
};

type BackendSandboxSubmitResult = {
  accepted: boolean;
  message: string;
  job: BackendSandboxJob | null;
};

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8002";

const panelTabs = [
  "SOC Command",
  "Threat Intel",
  "Vulnerability",
  "IOC Feed",
  "Workflow Health",
  "Cases",
  "Sandbox"
] as const;

type ViewTab = (typeof panelTabs)[number];

const viewProfiles: Record<ViewTab, {
  headline: string;
  rightRailTitle: string;
  focus: string;
  pipeline: string[];
}> = {
  "SOC Command": {
    headline: "Central command pane where intel, vulnerabilities, workflow health, and cases are fused for triage.",
    rightRailTitle: "SOC Fusion Snapshot",
    focus: "SOC Command combines all streams: live TI feed indicators, Defender/tool vulnerabilities, Torq workflow health, and case platforms.",
    pipeline: ["URLhaus", "ThreatFox", "Defender", "Torq", "ServiceNow", "Halo", "SOC Monitor"]
  },
  "Threat Intel": {
    headline: "Threat intel view fed by well-known free feeds (URLhaus, ThreatFox) plus manually curated entries.",
    rightRailTitle: "TI Feed Reports",
    focus: "This view tracks indicator-driven threat intelligence sourced from abuse.ch's URLhaus and ThreatFox feeds, plus any analyst-added custom indicators.",
    pipeline: ["URLhaus", "ThreatFox", "Custom Entries", "SOC Monitor"]
  },
  "Vulnerability": {
    headline: "Vulnerability view dedicated to Defender and related tooling for exposure management.",
    rightRailTitle: "Defender Vulnerability Reports",
    focus: "This pane focuses on vulnerability and exposure data from Defender and additional vuln tooling.",
    pipeline: ["Defender", "Other Vuln Tools", "Prioritization", "SOC Monitor"]
  },
  "IOC Feed": {
    headline: "Dedicated IOC feed view with source-tagged indicators synced every 6 hours from free TI feeds, plus custom entries.",
    rightRailTitle: "Live IOC Feed",
    focus: "This view reflects live indicator records synced from URLhaus and ThreatFox (abuse.ch), merged with any indicators added manually below.",
    pipeline: ["URLhaus", "ThreatFox", "Custom Entries", "SOC Monitor IOC Feed"]
  },
  "Workflow Health": {
    headline: "Workflow Health reports on Basyrix Decision Engine runs (secops-api → SOC Monitor) and Torq workflow reliability.",
    rightRailTitle: "Torq Workflow Failures",
    focus: "This pane highlights workflow failures, failure rates, and automation reliability from Torq.",
    pipeline: ["Torq Executions", "Failure Analysis", "SOC Monitor"]
  },
  "Cases": {
    headline: "Cases view for incident management from ServiceNow and Halo.",
    rightRailTitle: "Incident Case Intake",
    focus: "This pane tracks incident records synchronized from ServiceNow and Halo workflows.",
    pipeline: ["ServiceNow", "Halo", "Incident Queue", "SOC Monitor"]
  },
  "Sandbox": {
    headline: "Local sandbox submission and detonation tracking for suspicious artifacts.",
    rightRailTitle: "Sandbox Jobs",
    focus: "Submit suspicious URLs, hashes, or files to the connected sandbox provider and monitor verdict metadata.",
    pipeline: ["SOC Monitor", "Sandbox API", "Detonation", "Evidence"]
  }
};

function severityClass(level: FeedItem["severity"]): string {
  if (level === "critical") return "sev sev-critical";
  if (level === "high") return "sev sev-high";
  if (level === "medium") return "sev sev-medium";
  return "sev sev-low";
}

function toSeverity(level: string): FeedItem["severity"] {
  const value = level.toLowerCase();
  if (value === "critical") return "critical";
  if (value === "high") return "high";
  if (value === "medium") return "medium";
  return "low";
}

function mapRegionToCoords(region: string | null): { region: string; lat: number; lng: number } {
  const value = (region ?? "Global").toUpperCase();
  if (value === "US") return { region: "US", lat: 37.7749, lng: -122.4194 };
  if (value === "EU") return { region: "EU", lat: 52.52, lng: 13.405 };
  if (value === "APAC") return { region: "APAC", lat: 1.3521, lng: 103.8198 };
  return { region: "Global", lat: 51.5072, lng: -0.1276 };
}

function minutesAgoFromIso(timestamp: string | null): number {
  if (!timestamp) return 0;
  const asMs = Date.parse(timestamp);
  if (Number.isNaN(asMs)) return 0;
  const minutes = Math.floor((Date.now() - asMs) / 60000);
  return Math.max(minutes, 0);
}

function summarizeFinding(item: FeedItem): string {
  const separator = ": ";
  const sepIndex = item.title.indexOf(separator);
  const indicatorType = sepIndex >= 0 ? item.title.slice(0, sepIndex) : "indicator";
  const rawValue = sepIndex >= 0 ? item.title.slice(sepIndex + separator.length) : item.title;

  let compactValue = rawValue;
  if (indicatorType.toLowerCase() === "url") {
    try {
      const normalized = rawValue.replace(/^hxxp/i, "http");
      const parsed = new URL(normalized);
      const shortPath = parsed.pathname.length > 18 ? `${parsed.pathname.slice(0, 18)}...` : parsed.pathname;
      compactValue = `${parsed.hostname}${shortPath}`;
    } catch {
      // Fall back to generic truncation when URL parsing fails.
    }
  }

  if (compactValue.length > 96) {
    compactValue = `${compactValue.slice(0, 93)}...`;
  }

  return `[${item.feedSource}] ${indicatorType}: ${compactValue}`;
}

function formatTimestamp(timestamp: string | null): string {
  if (!timestamp) return "--";
  const value = Date.parse(timestamp);
  if (Number.isNaN(value)) return "--";
  return new Date(value).toLocaleString();
}

function mapIndicatorToFeedItem(indicator: BackendIndicator): FeedItem {
  const coords = mapRegionToCoords(indicator.region);
  return {
    id: `indicator-${indicator.id}`,
    indicatorId: indicator.id,
    source: indicator.source,
    feedSource: indicator.feed_source ?? indicator.source,
    title: `${indicator.indicator_type}: ${indicator.value}`,
    severity: toSeverity(indicator.threat_level),
    minutesAgo: minutesAgoFromIso(indicator.last_seen),
    region: coords.region,
    lat: coords.lat,
    lng: coords.lng
  };
}

function formatRelative(timestamp: string | null): string {
  if (!timestamp) return "--";
  const value = Date.parse(timestamp);
  if (Number.isNaN(value)) return "--";
  const diffMs = value - Date.now();
  const absMinutes = Math.max(Math.round(Math.abs(diffMs) / 60000), 0);
  if (absMinutes < 1) return "now";
  if (diffMs >= 0) return `in ${absMinutes}m`;
  return `${absMinutes}m ago`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ViewTab>(panelTabs[0]);
  const [region, setRegion] = useState("Global");
  const [customer, setCustomer] = useState("All Customers");
  const [mapMode, setMapMode] = useState<"2D" | "3D">("2D");
  const [indicatorFeeds, setIndicatorFeeds] = useState<FeedItem[]>([]);
  const [summary, setSummary] = useState<BackendSummary | null>(null);
  const [sourceCounts, setSourceCounts] = useState<Record<string, number>>({});
  const [feedStatus, setFeedStatus] = useState<BackendFeedStatus | null>(null);
  const [sandboxStatus, setSandboxStatus] = useState<BackendSandboxStatus | null>(null);
  const [sandboxJobs, setSandboxJobs] = useState<BackendSandboxJob[]>([]);
  const [sandboxUrl, setSandboxUrl] = useState("");
  const [sandboxArtifactType, setSandboxArtifactType] = useState<"url" | "domain" | "hash" | "file">("url");
  const [sandboxRequestedEngine, setSandboxRequestedEngine] = useState("auto");
  const [sandboxArtifactName, setSandboxArtifactName] = useState("");
  const [sandboxSubmittedBy, setSandboxSubmittedBy] = useState("analyst");
  const [sandboxCustomerId, setSandboxCustomerId] = useState("all-customers");
  const [sandboxSourceCaseId, setSandboxSourceCaseId] = useState("");
  const [sandboxFile, setSandboxFile] = useState<File | null>(null);
  const [sandboxSensitive, setSandboxSensitive] = useState(false);
  const [selectedSandboxJobId, setSelectedSandboxJobId] = useState<string | null>(null);
  const [sandboxSubmitMessage, setSandboxSubmitMessage] = useState<string | null>(null);
  const [sandboxError, setSandboxError] = useState<string | null>(null);
  const [sandboxSubmitting, setSandboxSubmitting] = useState(false);
  const [lastRefreshAt, setLastRefreshAt] = useState<string | null>(null);
  const [nextRefreshAt, setNextRefreshAt] = useState<string | null>(null);
  const [customValue, setCustomValue] = useState("");
  const [customType, setCustomType] = useState<"ip-dst" | "domain" | "url" | "hash">("ip-dst");
  const [customThreatLevel, setCustomThreatLevel] = useState<"low" | "medium" | "high" | "critical">("medium");
  const [customRegion, setCustomRegion] = useState<"Global" | "US" | "EU" | "APAC">("Global");
  const [customSubmitting, setCustomSubmitting] = useState(false);
  const [customMessage, setCustomMessage] = useState<string | null>(null);
  const [customError, setCustomError] = useState<string | null>(null);
  const [councilReviews, setCouncilReviews] = useState<Record<string, CouncilReview>>({});
  const [councilLoading, setCouncilLoading] = useState<Record<string, boolean>>({});
  const [councilErrors, setCouncilErrors] = useState<Record<string, string>>({});

  const refreshIntervalMs = 45000;

  useEffect(() => {
    setSandboxCustomerId(customer.toLowerCase().replace(/\s+/g, "-"));
  }, [customer]);

  useEffect(() => {
    let alive = true;

    async function loadDashboardSummary(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/dashboard/summary`);
        if (!response.ok) return;
        const data: BackendSummary = await response.json();
        if (!alive) return;
        setSummary(data);
      } catch {
        // Keep existing summary if the API is temporarily unavailable.
      }
    }

    async function loadSourceCounts(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/indicators/source-counts`);
        if (!response.ok) return;
        const data: Record<string, number> = await response.json();
        if (!alive) return;
        setSourceCounts(data);
      } catch {
        // Keep previous counts when endpoint is transiently unavailable.
      }
    }

    async function loadFeedStatus(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/integrations/misp/status`);
        if (!response.ok) return;
        const data: BackendFeedStatus = await response.json();
        if (!alive) return;
        setFeedStatus(data);
      } catch {
        // Keep previous status when endpoint is transiently unavailable.
      }
    }

    async function loadIndicators(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/indicators`);
        if (!response.ok) return;

        const indicators: BackendIndicator[] = await response.json();
        if (!alive) return;

        setIndicatorFeeds(indicators.map(mapIndicatorToFeedItem));
      } catch {
        // Leave existing dashboard data in place if the indicators fetch fails.
      }
    }

    async function loadSandboxStatus(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/integrations/sandbox/status`);
        if (!response.ok) return;
        const data: BackendSandboxStatus = await response.json();
        if (!alive) return;
        setSandboxStatus(data);
      } catch {
        // Keep previous sandbox status when endpoint is transiently unavailable.
      }
    }

    async function loadSandboxJobs(): Promise<void> {
      try {
        const response = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs`);
        if (!response.ok) return;
        const data: BackendSandboxJob[] = await response.json();
        if (!alive) return;
        setSandboxJobs(data);
      } catch {
        // Keep previous sandbox queue when endpoint is transiently unavailable.
      }
    }

    const runRefresh = async (): Promise<void> => {
      await Promise.all([
        loadIndicators(),
        loadDashboardSummary(),
        loadSourceCounts(),
        loadFeedStatus(),
        loadSandboxStatus(),
        loadSandboxJobs()
      ]);
      const now = new Date();
      setLastRefreshAt(now.toISOString());
      setNextRefreshAt(new Date(now.getTime() + refreshIntervalMs).toISOString());
    };

    void runRefresh();
    const intervalId = window.setInterval(() => {
      void runRefresh();
    }, refreshIntervalMs);

    return () => {
      alive = false;
      window.clearInterval(intervalId);
    };
  }, []);

  const activeView = useMemo(() => viewProfiles[activeTab], [activeTab]);

  const allFeeds = useMemo(() => [...indicatorFeeds], [indicatorFeeds]);

  const indicatorKpis = useMemo(() => {
    const criticalCount = allFeeds.filter((item) => item.severity === "critical").length;
    const highOrCritical = allFeeds.filter((item) => item.severity === "high" || item.severity === "critical").length;
    const regionsImpacted = new Set(allFeeds.map((item) => item.region)).size;
    return [
      { label: "Live IOCs", value: allFeeds.length, delta: "TI feeds" },
      { label: "High/Critical", value: highOrCritical, delta: "severity" },
      { label: "Critical IOCs", value: criticalCount, delta: "priority" },
      { label: "Regions Impacted", value: regionsImpacted, delta: "coverage" }
    ];
  }, [allFeeds]);

  const kpis = useMemo(() => {
    if (activeTab === "IOC Feed") {
      return indicatorKpis;
    }

    if (activeTab === "Threat Intel") {
      return [
        { label: "TI Reports", value: summary?.total_events ?? 0, delta: "intel" },
        { label: "High Priority", value: summary?.high_severity_alerts ?? 0, delta: "alerts" },
        { label: "Active Threats", value: summary?.active_threats ?? 0, delta: "tracked" },
        { label: "Sources Online", value: 2, delta: "URLhaus+ThreatFox" }
      ];
    }

    if (activeTab === "Vulnerability") {
      return [
        { label: "Assets At Risk", value: summary?.assets_at_risk ?? 0, delta: "exposure" },
        { label: "High Severity", value: summary?.high_severity_alerts ?? 0, delta: "vuln" },
        { label: "Open Incidents", value: summary?.open_incidents ?? 0, delta: "impact" },
        { label: "Tool Sources", value: 2, delta: "Defender+" }
      ];
    }

    if (activeTab === "Workflow Health") {
      const runs = summary?.workflow_runs ?? 0;
      const failures = summary?.workflow_failures ?? 0;
      const successRate = runs > 0 ? Math.round(((runs - failures) / runs) * 100) : 0;
      return [
        { label: "Workflow Runs", value: runs, delta: "Torq" },
        { label: "Failures", value: failures, delta: "errors" },
        { label: "Success Rate", value: `${successRate}%`, delta: "health" },
        { label: "Open Incidents", value: summary?.open_incidents ?? 0, delta: "linked" }
      ];
    }

    if (activeTab === "Cases") {
      return [
        { label: "Open Cases", value: summary?.open_incidents ?? 0, delta: "queue" },
        { label: "ServiceNow", value: 0, delta: "intake" },
        { label: "Halo", value: 0, delta: "intake" },
        { label: "Escalations", value: summary?.high_severity_alerts ?? 0, delta: "priority" }
      ];
    }

    if (activeTab === "Sandbox") {
      const providerLabel = sandboxStatus?.base_url?.includes(":8080")
        ? "API"
        : (sandboxStatus?.provider ?? "api").toUpperCase();
      return [
        { label: "Sandbox Proxy", value: providerLabel, delta: "local today" },
        { label: "Artifact Types", value: 4, delta: "url/hash/file today" },
        { label: "Engine Modes", value: 5, delta: "auto + fallback today" },
        { label: "Safety", value: "hidden", delta: "no engine UI links today" }
      ];
    }

    return [
      { label: "Active Threats", value: summary?.active_threats ?? 0, delta: "fusion" },
      { label: "High Severity", value: summary?.high_severity_alerts ?? 0, delta: "alerts" },
      { label: "Workflow Failures", value: summary?.workflow_failures ?? 0, delta: "Torq" },
      { label: "Open Incidents", value: summary?.open_incidents ?? 0, delta: "cases" }
    ];
  }, [activeTab, indicatorKpis, sandboxJobs, sandboxStatus?.provider, summary]);

  const topFindings = useMemo(() => {
    return allFeeds.slice(0, 3).map((item) => summarizeFinding(item));
  }, [allFeeds]);

  const feedSourceEntries = useMemo(() => {
    return Object.entries(sourceCounts).slice(0, 8);
  }, [sourceCounts]);

  const workflowStats = useMemo(() => {
    const runs = summary?.workflow_runs ?? 0;
    const failures = summary?.workflow_failures ?? 0;
    if (runs === 0) {
      return { successPct: 0, failurePct: 0, text: "No workflow runs yet" };
    }
    const successRuns = Math.max(runs - failures, 0);
    const successPct = Math.round((successRuns / runs) * 100);
    const failurePct = Math.max(100 - successPct, 0);
    return { successPct, failurePct, text: `Success: ${successPct}% · Failure: ${failurePct}%` };
  }, [summary]);

  const statusSummary = useMemo(() => {
    if (!feedStatus) {
      return {
        lastSync: formatTimestamp(lastRefreshAt),
        nextRun: formatTimestamp(nextRefreshAt),
        nextRunRelative: formatRelative(nextRefreshAt),
        upserts: "--",
        schedulerText: "Frontend refresh",
        error: null as string | null
      };
    }

    return {
      lastSync: formatTimestamp(feedStatus.last_sync_completed_at ?? lastRefreshAt),
      nextRun: formatTimestamp(feedStatus.next_scheduled_run_at ?? nextRefreshAt),
      nextRunRelative: formatRelative(feedStatus.next_scheduled_run_at ?? nextRefreshAt),
      upserts: feedStatus.last_sync_upserts != null ? String(feedStatus.last_sync_upserts) : "--",
      schedulerText: feedStatus.scheduler_enabled ? "Backend scheduler" : "Frontend refresh",
      error: feedStatus.last_error
    };
  }, [lastRefreshAt, feedStatus, nextRefreshAt]);

  const visibleFeeds = useMemo(() => {
    if (region === "Global") return allFeeds;
    return allFeeds.filter((item) => item.region === region);
  }, [allFeeds, region]);

  const showThreatMap = activeTab === "SOC Command" || activeTab === "IOC Feed";
  const mapTitle = activeTab === "IOC Feed" ? "IOC Region Map" : "SOC Threat Map";

  const workflowFailureCount = summary?.workflow_failures ?? 0;
  const workflowRunCount = summary?.workflow_runs ?? 0;
  const workflowFailureRate = workflowRunCount > 0 ? Math.round((workflowFailureCount / workflowRunCount) * 100) : 0;

  const selectedSandboxJob = useMemo(() => {
    if (!selectedSandboxJobId) return sandboxJobs[0] ?? null;
    return sandboxJobs.find((job) => job.sandbox_job_id === selectedSandboxJobId) ?? sandboxJobs[0] ?? null;
  }, [sandboxJobs, selectedSandboxJobId]);

  const sandboxCancelSupported = true;

  const submitSandboxUrl = async (): Promise<void> => {
    // Validate input based on artifact type
    if (sandboxArtifactType === "file") {
      if (!sandboxFile) {
        setSandboxError("Select a file before submitting to sandbox.");
        return;
      }
    } else {
      const artefactValue = sandboxUrl.trim();
      if (!artefactValue) {
        setSandboxError("Enter an artefact before submitting to sandbox.");
        return;
      }
    }

    if (sandboxArtifactType === "hash") {
      setSandboxError("Hash submissions are reserved for Azure sandbox profile.");
      return;
    }

    setSandboxSubmitting(true);
    setSandboxError(null);
    setSandboxSubmitMessage(null);

    try {
      let response;

      if (sandboxArtifactType === "file") {
        // File submission with FormData
        const formData = new FormData();
        formData.append("file", sandboxFile!);
        formData.append("customer_id", sandboxCustomerId || customer.toLowerCase().replace(/\s+/g, "-"));
        formData.append("submitted_by", sandboxSubmittedBy || "analyst");
        formData.append("source_case_id", sandboxSourceCaseId || "");
        formData.append("source_alert_id", sandboxSensitive ? "sensitive" : "");
        formData.append("environment_profile", "windows-latest");
        formData.append("network_profile", sandboxRequestedEngine === "isolated" ? "isolated" : "default");

        response = await fetch(`${API_BASE_URL}/integrations/sandbox/submit-file`, {
          method: "POST",
          body: formData
        });
      } else {
        // URL/Domain submission
        const artefactValue = sandboxUrl.trim();
        const normalizedUrl = sandboxArtifactType === "domain" && !/^https?:\/\//i.test(artefactValue)
          ? `https://${artefactValue}`
          : artefactValue;

        response = await fetch(`${API_BASE_URL}/integrations/sandbox/submit-url`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            customer_id: sandboxCustomerId || customer.toLowerCase().replace(/\s+/g, "-"),
            submitted_by: sandboxSubmittedBy || "analyst",
            url: normalizedUrl,
            source_case_id: sandboxSourceCaseId || undefined,
            source_alert_id: sandboxSensitive ? "sensitive" : undefined,
            environment_profile: "windows-latest",
            network_profile: sandboxRequestedEngine === "isolated" ? "isolated" : "default"
          })
        });
      }

      if (!response.ok) {
        const detail = await response.text();
        throw new Error(detail || `Submit failed (${response.status})`);
      }

      const result: BackendSandboxSubmitResult = await response.json();
      setSandboxSubmitMessage(result.message);
      setSelectedSandboxJobId(result.job?.sandbox_job_id ?? null);
      setSandboxUrl("");
      setSandboxFile(null);

      const jobsResponse = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs`);
      if (jobsResponse.ok) {
        const jobs: BackendSandboxJob[] = await jobsResponse.json();
        setSandboxJobs(jobs);
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : "Sandbox submission failed";
      setSandboxError(message);
    } finally {
      setSandboxSubmitting(false);
    }
  };

  const cancelSandboxJob = async (jobId: string): Promise<void> => {
    if (!sandboxCancelSupported) {
      setSandboxError("Cancel is disabled by the current local CAPE configuration (Task Deletion API disabled).");
      return;
    }

    try {
      const response = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs/${jobId}/cancel`, { method: "POST" });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error(detail || `Cancel failed (${response.status})`);
      }

      const jobsResponse = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs`);
      if (jobsResponse.ok) {
        const jobs: BackendSandboxJob[] = await jobsResponse.json();
        setSandboxJobs(jobs);
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : "Sandbox cancel failed";
      setSandboxError(message);
    }
  };

  const submitCustomIndicator = async (): Promise<void> => {
    const value = customValue.trim();
    if (!value) {
      setCustomError("Enter an indicator value before submitting.");
      return;
    }

    setCustomSubmitting(true);
    setCustomError(null);
    setCustomMessage(null);

    try {
      const response = await fetch(`${API_BASE_URL}/indicators/custom`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          value,
          indicator_type: customType,
          threat_level: customThreatLevel,
          region: customRegion === "Global" ? null : customRegion
        })
      });

      if (!response.ok) {
        const detail = await response.json().catch(() => null);
        throw new Error(detail?.detail || `Submit failed (${response.status})`);
      }

      setCustomMessage("Indicator added.");
      setCustomValue("");

      const indicatorsResponse = await fetch(`${API_BASE_URL}/indicators`);
      if (indicatorsResponse.ok) {
        const indicators: BackendIndicator[] = await indicatorsResponse.json();
        setIndicatorFeeds(indicators.map(mapIndicatorToFeedItem));
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : "Custom indicator submission failed";
      setCustomError(message);
    } finally {
      setCustomSubmitting(false);
    }
  };

  // Ties the dashboard to services/council-api's multi-model deliberation: an analyst can send
  // any indicator for a governed triage opinion (respond -> rank -> synthesize -> verify -> gate)
  // instead of reading raw feed fields alone. See secops/soc-monitor/worker's
  // POST /indicators/:id/council-review.
  const requestCouncilReview = async (indicatorId: string): Promise<void> => {
    setCouncilLoading((prev) => ({ ...prev, [indicatorId]: true }));
    setCouncilErrors((prev) => ({ ...prev, [indicatorId]: "" }));
    try {
      const response = await fetch(`${API_BASE_URL}/indicators/${indicatorId}/council-review`, { method: "POST" });
      if (!response.ok) {
        const detail = await response.json().catch(() => null);
        throw new Error(detail?.detail || `Council review failed (${response.status})`);
      }
      const review: CouncilReview = await response.json();
      setCouncilReviews((prev) => ({ ...prev, [indicatorId]: review }));
    } catch (error) {
      const message = error instanceof Error ? error.message : "Council review failed";
      setCouncilErrors((prev) => ({ ...prev, [indicatorId]: message }));
    } finally {
      setCouncilLoading((prev) => ({ ...prev, [indicatorId]: false }));
    }
  };

  return (
    <div className="wm-shell">
      <header className="wm-header">
        <div className="brand-wrap">
          <img className="brand-mark" src="/basyrix-logo.png" alt="Basyrix" width="36" height="36" />
          <div>
            <h1>Basyrix / SOC Monitor</h1>
            <p>SecOps layer — Basyrix Decision Engine</p>
          </div>
        </div>

        <div className="header-controls">
          <span className="live-pill">LIVE</span>
          <select value={customer} onChange={(e) => setCustomer(e.target.value)}>
            <option>All Customers</option>
            <option>Customer A</option>
            <option>Customer B</option>
          </select>
          <select value={region} onChange={(e) => setRegion(e.target.value)}>
            <option>Global</option>
            <option>US</option>
            <option>EU</option>
            <option>APAC</option>
          </select>
        </div>
      </header>

      <div className="wm-main">
        <aside className="left-rail">
          <h2>Views</h2>
          <nav>
            {panelTabs.map((tab) => (
              <button
                key={tab}
                className={tab === activeTab ? "rail-btn active" : "rail-btn"}
                onClick={() => setActiveTab(tab)}
              >
                {tab}
              </button>
            ))}
          </nav>

          <div className="rail-card">
            <h3>Risk Rank</h3>
            <ol>
              <li>Live IOC Pressure · {allFeeds.length}</li>
              <li>High/Critical IOC Load · {kpis[1].value}</li>
              <li>Critical IOC Exposure · {kpis[2].value}</li>
            </ol>
          </div>

          <div className="rail-card integration-card">
            <h3>TI Feed Integration Flow</h3>
            <p>{activeView.focus}</p>
            <div className="integration-flow">
              {activeView.pipeline.map((step) => (
                <span key={step} className="integration-step">{step}</span>
              ))}
            </div>
          </div>
        </aside>

        <section className="center-stage">
          <div className="stage-top">
            <h2>{activeTab}</h2>
            <p>{activeView.headline}</p>
          </div>

          <div className="kpi-grid">
            {kpis.map((kpi) => (
              <article key={kpi.label} className="kpi-card">
                <span>{kpi.label}</span>
                <strong>{kpi.value}</strong>
                <em>{kpi.delta} today</em>
              </article>
            ))}
          </div>

          {showThreatMap ? (
            <div className="map-panel">
              <div className="panel-head">
                <h3>{mapTitle}</h3>
                <div className="panel-head-right">
                  <span>{region}</span>
                  <div className="map-mode-toggle" aria-label="Map mode toggle">
                    <button
                      className={mapMode === "2D" ? "map-mode-btn active" : "map-mode-btn"}
                      onClick={() => setMapMode("2D")}
                    >
                      2D
                    </button>
                    <button
                      className={mapMode === "3D" ? "map-mode-btn active" : "map-mode-btn"}
                      onClick={() => setMapMode("3D")}
                    >
                      3D
                    </button>
                  </div>
                </div>
              </div>
              <div className="map-canvas">
                <Suspense fallback={<div className="map-loading">Loading map...</div>}>
                  {mapMode === "2D" ? <SocMap points={visibleFeeds} /> : <SocGlobe points={visibleFeeds} />}
                </Suspense>
              </div>
              {activeTab === "IOC Feed" ? (
                <p className="map-note">IOC positions are currently estimated from feed region metadata (US/EU/APAC/Global), not precise IP geolocation.</p>
              ) : null}
            </div>
          ) : (
            <div className="map-panel context-main-panel">
              <div className="panel-head">
                <h3>{activeTab} Operational Panel</h3>
              </div>
              <div className="context-main-content">
                {activeTab === "Sandbox" ? (
                  <div className="sandbox-legacy-layout">
                    <article className="panel sandbox-panel sandbox-submit-panel">
                      <h3>New Submission</h3>
                      <div className="sandbox-form-grid">
                        <label>
                          <span>Artifact type</span>
                          <select value={sandboxArtifactType} onChange={(e) => setSandboxArtifactType(e.target.value as "url" | "domain" | "hash" | "file") }>
                            <option value="url">url</option>
                            <option value="domain">domain</option>
                            <option value="hash">hash</option>
                            <option value="file">file</option>
                          </select>
                        </label>
                        <label>
                          <span>Requested engine</span>
                          <select value={sandboxRequestedEngine} onChange={(e) => setSandboxRequestedEngine(e.target.value)}>
                            <option value="auto">auto</option>
                            <option value="cape">cape</option>
                            <option value="azure">azure</option>
                            <option value="isolated">isolated</option>
                            <option value="fallback">fallback</option>
                          </select>
                        </label>
                        <label className="sandbox-form-span-2">
                          <span>{sandboxArtifactType === "domain" ? "Domain" : sandboxArtifactType === "file" ? "File" : "URL"}</span>
                          {sandboxArtifactType === "file" ? (
                            <input
                              type="file"
                              onChange={(e) => setSandboxFile(e.target.files?.[0] || null)}
                            />
                          ) : (
                            <input
                              type="text"
                              placeholder={sandboxArtifactType === "domain" ? "example.org" : "https://example.org/test"}
                              value={sandboxUrl}
                              onChange={(e) => setSandboxUrl(e.target.value)}
                            />
                          )}
                        </label>
                        <label className="sandbox-form-span-2">
                          <span>Artifact name</span>
                          <input
                            type="text"
                            placeholder="Sample label"
                            value={sandboxArtifactName}
                            onChange={(e) => setSandboxArtifactName(e.target.value)}
                          />
                        </label>
                        <label>
                          <span>Submitted by</span>
                          <input
                            type="text"
                            value={sandboxSubmittedBy}
                            onChange={(e) => setSandboxSubmittedBy(e.target.value)}
                          />
                        </label>
                        <label>
                          <span>Customer ID</span>
                          <input
                            type="text"
                            value={sandboxCustomerId}
                            onChange={(e) => setSandboxCustomerId(e.target.value)}
                          />
                        </label>
                        <label className="sandbox-form-span-2">
                          <span>Source case ID</span>
                          <input
                            type="text"
                            value={sandboxSourceCaseId}
                            onChange={(e) => setSandboxSourceCaseId(e.target.value)}
                          />
                        </label>
                        <label className="sandbox-flag">
                          <input
                            type="checkbox"
                            checked={sandboxSensitive}
                            onChange={(e) => setSandboxSensitive(e.target.checked)}
                          />
                          Sensitive
                        </label>
                      </div>
                      <p className="sandbox-helper">Submit a harmless test URL.</p>
                      <button className="sandbox-submit-btn" onClick={() => void submitSandboxUrl()} disabled={sandboxSubmitting}>
                        {sandboxSubmitting ? "Submitting..." : "Submit to Sandbox"}
                      </button>
                      {sandboxSubmitMessage ? <p className="sandbox-success">{sandboxSubmitMessage}</p> : null}
                      {sandboxError ? <p className="sandbox-error">{sandboxError}</p> : null}
                    </article>

                    <article className="panel sandbox-panel">
                      <h3>Engine Status</h3>
                      <p className="sandbox-status-text">{sandboxStatus?.detail ?? "Waiting for sandbox status."}</p>
                    </article>

                    <article className="panel sandbox-panel">
                      <h3>Submissions</h3>
                      <div className="sandbox-job-list">
                        {sandboxJobs.length === 0 ? (
                          <p className="source-empty">No sandbox submissions yet.</p>
                        ) : (
                          sandboxJobs.slice(0, 12).map((job) => (
                            <button
                              key={job.sandbox_job_id}
                              className={selectedSandboxJob?.sandbox_job_id === job.sandbox_job_id ? "sandbox-job-item sandbox-job-item-active" : "sandbox-job-item"}
                              onClick={() => setSelectedSandboxJobId(job.sandbox_job_id)}
                            >
                              <div className="sandbox-job-head">
                                <strong>{job.sandbox_job_id}</strong>
                                <span className="source-tag">{job.status}</span>
                              </div>
                              <p>{job.url ?? job.artefact_name ?? "No artifact value"}</p>
                              <div className="sandbox-job-meta">
                                <span>Verdict: {job.verdict ?? "pending"}</span>
                                <span>Risk: {job.risk_score ?? "--"}</span>
                              </div>
                            </button>
                          ))
                        )}
                      </div>
                    </article>

                    <article className="panel sandbox-panel">
                      <h3>Analysis Snapshot</h3>
                      <p className="sandbox-status-text">{sandboxStatus?.detail ?? "Waiting for sandbox status."}</p>
                      <div className="sandbox-snapshot-grid">
                        <div className="sandbox-snapshot-item">
                          <span>Submissions</span>
                          <strong>{sandboxJobs.length}</strong>
                        </div>
                        <div className="sandbox-snapshot-item">
                          <span>Selected</span>
                          <strong>{selectedSandboxJob?.sandbox_job_id ?? "none"}</strong>
                        </div>
                        <div className="sandbox-snapshot-item">
                          <span>Backend</span>
                          <strong>{sandboxStatus?.healthy ? "online" : "offline"}</strong>
                        </div>
                        <div className="sandbox-snapshot-item">
                          <span>Engine detail</span>
                          <strong>{sandboxStatus?.provider ?? "--"}</strong>
                        </div>
                      </div>
                    </article>

                    <article className="panel sandbox-panel sandbox-form-span-2">
                      <h3>Job Detail</h3>
                      {selectedSandboxJob ? (
                        <div className="sandbox-job-detail">
                          <div className="sandbox-job-meta"><span>ID</span><strong>{selectedSandboxJob.sandbox_job_id}</strong></div>
                          <div className="sandbox-job-meta"><span>Status</span><strong>{selectedSandboxJob.status}</strong></div>
                          <div className="sandbox-job-meta"><span>Artifact</span><strong>{selectedSandboxJob.url ?? selectedSandboxJob.artefact_name ?? "--"}</strong></div>
                          <div className="sandbox-job-meta"><span>Verdict</span><strong>{selectedSandboxJob.verdict ?? "pending"}</strong></div>
                          <div className="sandbox-job-meta"><span>Risk</span><strong>{selectedSandboxJob.risk_score ?? "--"}</strong></div>
                          <div className="sandbox-job-meta"><span>Provider</span><strong>{sandboxStatus?.provider ?? "unconfigured"}</strong></div>
                          {selectedSandboxJob.status.toLowerCase() !== "completed" && selectedSandboxJob.status.toLowerCase() !== "cancelled" ? (
                            <button
                              className="sandbox-cancel-btn"
                              onClick={() => void cancelSandboxJob(selectedSandboxJob.sandbox_job_id)}
                              disabled={!sandboxCancelSupported}
                              title={sandboxCancelSupported ? "Cancel selected job" : "Cancel disabled by current sandbox configuration"}
                            >
                              Cancel selected job
                            </button>
                          ) : null}
                          {!sandboxCancelSupported ? (
                            <p className="sandbox-helper">Cancel is disabled by current local CAPE settings. Azure/custom providers can enable it.</p>
                          ) : null}
                        </div>
                      ) : (
                        <p className="source-empty">Select a submission to inspect it.</p>
                      )}
                    </article>
                  </div>
                ) : (
                  <>
                    <article className="panel">
                      <h3>{activeView.rightRailTitle}</h3>
                      <p>{activeView.focus}</p>
                    </article>
                    <article className="panel">
                      <h3>Current Scope</h3>
                      <ul>
                        {activeView.pipeline.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ul>
                    </article>
                  </>
                )}
              </div>
            </div>
          )}

          <div className="bottom-grid">
            <article className="panel">
              <h3>Top Risk Findings</h3>
              <ul>
                {topFindings.length > 0 ? (
                  topFindings.map((finding) => <li key={finding}>{finding}</li>)
                ) : (
                  <li>No live IOC findings yet.</li>
                )}
              </ul>
            </article>
            <article className="panel">
              <h3>Workflow Success vs Failure</h3>
              <p>{workflowStats.text}</p>
              <div className="bar">
                <span style={{ width: `${workflowStats.successPct}%` }} />
              </div>
            </article>
          </div>
        </section>

        <aside className="right-rail">
          <h2>{activeView.rightRailTitle}</h2>
          {activeTab === "IOC Feed" ? (
            <>
              <div className="sync-status">
                <h3>Feed Sync Status</h3>
                <div className="sync-row"><span>Scheduler</span><strong>{statusSummary.schedulerText}</strong></div>
                <div className="sync-row"><span>Last Sync</span><strong>{statusSummary.lastSync}</strong></div>
                <div className="sync-row"><span>Last Upserts</span><strong>{statusSummary.upserts}</strong></div>
                <div className="sync-row"><span>Next Run</span><strong>{statusSummary.nextRun}</strong></div>
                <div className="sync-hint">{statusSummary.nextRunRelative}</div>
                {statusSummary.error ? <p className="sync-error">Last error: {statusSummary.error}</p> : null}
              </div>
              <div className="source-counts">
                <h3>Feed Sources</h3>
                {feedSourceEntries.length > 0 ? (
                  <div className="source-tags">
                    {feedSourceEntries.map(([sourceName, count]) => (
                      <span key={sourceName} className="source-tag">{sourceName} {count}</span>
                    ))}
                  </div>
                ) : (
                  <p className="source-empty">Waiting for feed source data...</p>
                )}
              </div>
              <div className="rail-card">
                <h3>Add Custom Indicator</h3>
                <div className="sandbox-form-grid">
                  <label className="sandbox-form-span-2">
                    <span>Value</span>
                    <input
                      type="text"
                      placeholder="e.g. 185.199.108.153 or evil.example.test"
                      value={customValue}
                      onChange={(e) => setCustomValue(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>Type</span>
                    <select value={customType} onChange={(e) => setCustomType(e.target.value as typeof customType)}>
                      <option value="ip-dst">ip</option>
                      <option value="domain">domain</option>
                      <option value="url">url</option>
                      <option value="hash">hash</option>
                    </select>
                  </label>
                  <label>
                    <span>Threat level</span>
                    <select value={customThreatLevel} onChange={(e) => setCustomThreatLevel(e.target.value as typeof customThreatLevel)}>
                      <option value="low">low</option>
                      <option value="medium">medium</option>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                    </select>
                  </label>
                  <label className="sandbox-form-span-2">
                    <span>Region</span>
                    <select value={customRegion} onChange={(e) => setCustomRegion(e.target.value as typeof customRegion)}>
                      <option value="Global">Global</option>
                      <option value="US">US</option>
                      <option value="EU">EU</option>
                      <option value="APAC">APAC</option>
                    </select>
                  </label>
                </div>
                <button className="sandbox-submit-btn" onClick={() => void submitCustomIndicator()} disabled={customSubmitting}>
                  {customSubmitting ? "Adding..." : "Add Indicator"}
                </button>
                {customMessage ? <p className="sandbox-success">{customMessage}</p> : null}
                {customError ? <p className="sandbox-error">{customError}</p> : null}
              </div>
              <div className="feed-list">
                {visibleFeeds.map((item) => {
                  const review = councilReviews[item.indicatorId];
                  const loading = Boolean(councilLoading[item.indicatorId]);
                  const error = councilErrors[item.indicatorId];
                  return (
                    <article key={item.id} className="feed-item">
                      <div className="feed-top">
                        <span>{item.feedSource}</span>
                        <span className={severityClass(item.severity)}>{item.severity}</span>
                      </div>
                      <p>{item.title}</p>
                      <div className="feed-meta">
                        <span>{item.region}</span>
                        <span>{item.minutesAgo}m ago</span>
                      </div>
                      <button
                        className="council-review-btn"
                        onClick={() => void requestCouncilReview(item.indicatorId)}
                        disabled={loading}
                      >
                        {loading ? "Consulting council..." : review ? "Re-run council review" : "Council review"}
                      </button>
                      {error ? <p className="sync-error">{error}</p> : null}
                      {review ? (
                        <div className="council-review-result">
                          <div className="feed-meta">
                            <span>Consensus {review.consensus_score !== null ? `${Math.round(review.consensus_score * 100)}%` : "--"}</span>
                            <span>Verified {review.verification_score !== null ? `${Math.round(review.verification_score * 100)}%` : "--"}</span>
                          </div>
                          <p>{review.synthesis ?? "No synthesis returned."}</p>
                        </div>
                      ) : null}
                    </article>
                  );
                })}
              </div>
            </>
          ) : null}

          {activeTab === "Threat Intel" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>TI Feed Sources</h3>
                <p>Live indicators are synced every 6 hours from abuse.ch's URLhaus and ThreatFox feeds, merged with any analyst-added custom entries.</p>
                <div className="source-tags">
                  <span className="source-tag">Provider: URLhaus</span>
                  <span className="source-tag">Provider: ThreatFox</span>
                  <span className="source-tag">Provider: Custom entries</span>
                </div>
                {feedStatus?.last_error ? <p className="sync-error">Last error: {feedStatus.last_error}</p> : null}
              </article>
              <article className="context-card">
                <h3>Intel Correlation</h3>
                <p>Indicators are normalized and correlated in SOC Monitor for severity and campaign tracking.</p>
              </article>
            </div>
          ) : null}

          {activeTab === "Vulnerability" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>Defender Exposure</h3>
                <p>Defender vulnerability and exposure findings will populate this queue.</p>
                <div className="source-tags">
                  <span className="source-tag">Primary: Defender</span>
                  <span className="source-tag">Secondary: Other tooling</span>
                </div>
              </article>
              <article className="context-card">
                <h3>Prioritization Model</h3>
                <p>Risk scoring combines severity, exploitability, and active threat overlap from live telemetry.</p>
              </article>
            </div>
          ) : null}

          {activeTab === "Workflow Health" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>Run Summary</h3>
                <div className="sync-row"><span>Workflow Runs</span><strong>{workflowRunCount}</strong></div>
                <div className="sync-row"><span>Failures</span><strong>{workflowFailureCount}</strong></div>
                <div className="sync-row"><span>Failure Rate</span><strong>{workflowFailureRate}%</strong></div>
              </article>
              <article className="context-card">
                <h3>Automation Sources</h3>
                <p>Workflow results flow in from the Basyrix SecOps Decision Engine (secops-api) and Torq. Each run is bridged to this dashboard automatically after execution.</p>
                <div className="source-tags">
                  <span className="source-tag">Basyrix SecOps</span>
                  <span className="source-tag">Torq</span>
                </div>
              </article>
            </div>
          ) : null}

          {activeTab === "Cases" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>Incident Intake</h3>
                <p>Case ingestion is mapped to incident records from ServiceNow and Halo.</p>
                <div className="source-tags">
                  <span className="source-tag">ServiceNow</span>
                  <span className="source-tag">Halo</span>
                </div>
              </article>
              <article className="context-card">
                <h3>Case Orchestration</h3>
                <p>Case status, ownership, and escalation tracking will centralize here for SOC analysts.</p>
              </article>
            </div>
          ) : null}

          {activeTab === "SOC Command" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>Cross-Platform Snapshot</h3>
                <div className="sync-row"><span>Live IOCs</span><strong>{allFeeds.length}</strong></div>
                <div className="sync-row"><span>High/Critical</span><strong>{kpis[1].value}</strong></div>
                <div className="sync-row"><span>Workflow Failures</span><strong>{workflowFailureCount}</strong></div>
              </article>
              <article className="context-card">
                <h3>Integrated Sources</h3>
                <div className="source-tags">
                  <span className="source-tag">URLhaus + ThreatFox</span>
                  <span className="source-tag">Defender Vuln</span>
                  <span className="source-tag">Torq Health</span>
                  <span className="source-tag">ServiceNow Cases</span>
                  <span className="source-tag">Halo Cases</span>
                </div>
              </article>
            </div>
          ) : null}

          {activeTab === "Sandbox" ? (
            <div className="context-panels">
              <article className="context-card">
                <h3>Sandbox Link</h3>
                <div className="sync-row"><span>Configured</span><strong>{sandboxStatus?.configured ? "Yes" : "No"}</strong></div>
                <div className="sync-row"><span>Healthy</span><strong>{sandboxStatus?.healthy ? "Connected" : "Unavailable"}</strong></div>
                <div className="sync-row"><span>Provider</span><strong>{sandboxStatus?.provider ?? "unconfigured"}</strong></div>
                <p>{sandboxStatus?.detail ?? "Waiting for sandbox status."}</p>
              </article>
              <article className="context-card">
                <h3>Sandbox Flow</h3>
                <div className="source-tags">
                  <span className="source-tag">Submit URL</span>
                  <span className="source-tag">Detonate</span>
                  <span className="source-tag">Verdict</span>
                  <span className="source-tag">Publish IOC</span>
                </div>
              </article>
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
