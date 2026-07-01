import { jsx as _jsx, jsxs as _jsxs, Fragment as _Fragment } from "react/jsx-runtime";
import { Suspense, lazy, useEffect, useMemo, useState } from "react";
const SocMap = lazy(() => import("./components/SocMap").then((m) => ({ default: m.SocMap })));
const SocGlobe = lazy(() => import("./components/SocGlobe").then((m) => ({ default: m.SocGlobe })));
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8002";
const panelTabs = [
    "SOC Command",
    "Threat Intel",
    "Vulnerability",
    "IOC Feed",
    "Workflow Health",
    "Cases",
    "Sandbox"
];
const viewProfiles = {
    "SOC Command": {
        headline: "Central command pane where intel, vulnerabilities, workflow health, and cases are fused for triage.",
        rightRailTitle: "SOC Fusion Snapshot",
        focus: "SOC Command combines all streams: Cyble intel, Defender/tool vulnerabilities, Torq workflow health, and case platforms.",
        pipeline: ["Cyble", "Defender", "Torq", "ServiceNow", "Halo", "SOC Monitor"]
    },
    "Threat Intel": {
        headline: "Threat intel view dedicated to external reporting sources such as Cyble.",
        rightRailTitle: "Cyble Threat Reports",
        focus: "This view tracks report-driven threat intelligence, prioritizing Cyble and partner intel provider outputs.",
        pipeline: ["Cyble Reports", "Intel Enrichment", "SOC Monitor"]
    },
    "Vulnerability": {
        headline: "Vulnerability view dedicated to Defender and related tooling for exposure management.",
        rightRailTitle: "Defender Vulnerability Reports",
        focus: "This pane focuses on vulnerability and exposure data from Defender and additional vuln tooling.",
        pipeline: ["Defender", "Other Vuln Tools", "Prioritization", "SOC Monitor"]
    },
    "IOC Feed": {
        headline: "Dedicated MISP IOC feed view with source-tagged, continuously synced live indicators.",
        rightRailTitle: "Dedicated MISP IOC Feed",
        focus: "This view is intentionally MISP-only and reflects live indicator records synchronized from MISP.",
        pipeline: ["Cyble/Other Feeds", "MISP Ingestion", "MISP Correlation", "SOC Monitor IOC Feed"]
    },
    "Workflow Health": {
        headline: "Workflow Health is dedicated to Torq workflow failure and reliability reporting.",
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
function severityClass(level) {
    if (level === "critical")
        return "sev sev-critical";
    if (level === "high")
        return "sev sev-high";
    if (level === "medium")
        return "sev sev-medium";
    return "sev sev-low";
}
function toSeverity(level) {
    const value = level.toLowerCase();
    if (value === "critical")
        return "critical";
    if (value === "high")
        return "high";
    if (value === "medium")
        return "medium";
    return "low";
}
function mapRegionToCoords(region) {
    const value = (region ?? "Global").toUpperCase();
    if (value === "US")
        return { region: "US", lat: 37.7749, lng: -122.4194 };
    if (value === "EU")
        return { region: "EU", lat: 52.52, lng: 13.405 };
    if (value === "APAC")
        return { region: "APAC", lat: 1.3521, lng: 103.8198 };
    return { region: "Global", lat: 51.5072, lng: -0.1276 };
}
function minutesAgoFromIso(timestamp) {
    if (!timestamp)
        return 0;
    const asMs = Date.parse(timestamp);
    if (Number.isNaN(asMs))
        return 0;
    const minutes = Math.floor((Date.now() - asMs) / 60000);
    return Math.max(minutes, 0);
}
function summarizeFinding(item) {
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
        }
        catch {
            // Fall back to generic truncation when URL parsing fails.
        }
    }
    if (compactValue.length > 96) {
        compactValue = `${compactValue.slice(0, 93)}...`;
    }
    return `[${item.feedSource}] ${indicatorType}: ${compactValue}`;
}
function formatTimestamp(timestamp) {
    if (!timestamp)
        return "--";
    const value = Date.parse(timestamp);
    if (Number.isNaN(value))
        return "--";
    return new Date(value).toLocaleString();
}
function formatRelative(timestamp) {
    if (!timestamp)
        return "--";
    const value = Date.parse(timestamp);
    if (Number.isNaN(value))
        return "--";
    const diffMs = value - Date.now();
    const absMinutes = Math.max(Math.round(Math.abs(diffMs) / 60000), 0);
    if (absMinutes < 1)
        return "now";
    if (diffMs >= 0)
        return `in ${absMinutes}m`;
    return `${absMinutes}m ago`;
}
export default function App() {
    const [activeTab, setActiveTab] = useState(panelTabs[0]);
    const [region, setRegion] = useState("Global");
    const [customer, setCustomer] = useState("All Customers");
    const [mapMode, setMapMode] = useState("2D");
    const [mispFeeds, setMispFeeds] = useState([]);
    const [summary, setSummary] = useState(null);
    const [sourceCounts, setSourceCounts] = useState({});
    const [mispStatus, setMispStatus] = useState(null);
    const [sandboxStatus, setSandboxStatus] = useState(null);
    const [sandboxJobs, setSandboxJobs] = useState([]);
    const [sandboxUrl, setSandboxUrl] = useState("");
    const [sandboxArtifactType, setSandboxArtifactType] = useState("url");
    const [sandboxRequestedEngine, setSandboxRequestedEngine] = useState("auto");
    const [sandboxArtifactName, setSandboxArtifactName] = useState("");
    const [sandboxSubmittedBy, setSandboxSubmittedBy] = useState("analyst");
    const [sandboxCustomerId, setSandboxCustomerId] = useState("all-customers");
    const [sandboxSourceCaseId, setSandboxSourceCaseId] = useState("");
    const [sandboxSensitive, setSandboxSensitive] = useState(false);
    const [selectedSandboxJobId, setSelectedSandboxJobId] = useState(null);
    const [sandboxSubmitMessage, setSandboxSubmitMessage] = useState(null);
    const [sandboxError, setSandboxError] = useState(null);
    const [sandboxSubmitting, setSandboxSubmitting] = useState(false);
    const [lastRefreshAt, setLastRefreshAt] = useState(null);
    const [nextRefreshAt, setNextRefreshAt] = useState(null);
    const refreshIntervalMs = 45000;
    useEffect(() => {
        setSandboxCustomerId(customer.toLowerCase().replace(/\s+/g, "-"));
    }, [customer]);
    useEffect(() => {
        let alive = true;
        async function loadDashboardSummary() {
            try {
                const response = await fetch(`${API_BASE_URL}/dashboard/summary`);
                if (!response.ok)
                    return;
                const data = await response.json();
                if (!alive)
                    return;
                setSummary(data);
            }
            catch {
                // Keep existing summary if the API is temporarily unavailable.
            }
        }
        async function loadSourceCounts() {
            try {
                const response = await fetch(`${API_BASE_URL}/indicators/source-counts?source=MISP`);
                if (!response.ok)
                    return;
                const data = await response.json();
                if (!alive)
                    return;
                setSourceCounts(data);
            }
            catch {
                // Keep previous counts when endpoint is transiently unavailable.
            }
        }
        async function loadMispStatus() {
            try {
                const response = await fetch(`${API_BASE_URL}/integrations/misp/status`);
                if (!response.ok)
                    return;
                const data = await response.json();
                if (!alive)
                    return;
                setMispStatus(data);
            }
            catch {
                // Keep previous status when endpoint is transiently unavailable.
            }
        }
        async function loadMispIndicators() {
            try {
                const response = await fetch(`${API_BASE_URL}/indicators?source=MISP`);
                if (!response.ok)
                    return;
                const indicators = await response.json();
                if (!alive)
                    return;
                const mappedFeeds = indicators.map((indicator) => {
                    const coords = mapRegionToCoords(indicator.region);
                    return {
                        id: `misp-${indicator.id}`,
                        source: "MISP",
                        feedSource: indicator.feed_source ?? "MISP",
                        title: `${indicator.indicator_type}: ${indicator.value}`,
                        severity: toSeverity(indicator.threat_level),
                        minutesAgo: minutesAgoFromIso(indicator.last_seen),
                        region: coords.region,
                        lat: coords.lat,
                        lng: coords.lng
                    };
                });
                setMispFeeds(mappedFeeds);
            }
            catch {
                // Leave existing dashboard data in place if MISP fetch fails.
            }
        }
        async function loadSandboxStatus() {
            try {
                const response = await fetch(`${API_BASE_URL}/integrations/sandbox/status`);
                if (!response.ok)
                    return;
                const data = await response.json();
                if (!alive)
                    return;
                setSandboxStatus(data);
            }
            catch {
                // Keep previous sandbox status when endpoint is transiently unavailable.
            }
        }
        async function loadSandboxJobs() {
            try {
                const response = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs`);
                if (!response.ok)
                    return;
                const data = await response.json();
                if (!alive)
                    return;
                setSandboxJobs(data);
            }
            catch {
                // Keep previous sandbox queue when endpoint is transiently unavailable.
            }
        }
        const runRefresh = async () => {
            await Promise.all([
                loadMispIndicators(),
                loadDashboardSummary(),
                loadSourceCounts(),
                loadMispStatus(),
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
    const allFeeds = useMemo(() => [...mispFeeds], [mispFeeds]);
    const mispKpis = useMemo(() => {
        const criticalCount = allFeeds.filter((item) => item.severity === "critical").length;
        const highOrCritical = allFeeds.filter((item) => item.severity === "high" || item.severity === "critical").length;
        const regionsImpacted = new Set(allFeeds.map((item) => item.region)).size;
        return [
            { label: "Live IOCs", value: allFeeds.length, delta: "MISP" },
            { label: "High/Critical", value: highOrCritical, delta: "severity" },
            { label: "Critical IOCs", value: criticalCount, delta: "priority" },
            { label: "Regions Impacted", value: regionsImpacted, delta: "coverage" }
        ];
    }, [allFeeds]);
    const kpis = useMemo(() => {
        if (activeTab === "IOC Feed") {
            return mispKpis;
        }
        if (activeTab === "Threat Intel") {
            return [
                { label: "Cyble Reports", value: summary?.total_events ?? 0, delta: "intel" },
                { label: "High Priority", value: summary?.high_severity_alerts ?? 0, delta: "alerts" },
                { label: "Active Threats", value: summary?.active_threats ?? 0, delta: "tracked" },
                { label: "Sources Online", value: 1, delta: "Cyble" }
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
    }, [activeTab, mispKpis, sandboxJobs, sandboxStatus?.provider, summary]);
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
        if (!mispStatus) {
            return {
                lastSync: formatTimestamp(lastRefreshAt),
                nextRun: formatTimestamp(nextRefreshAt),
                nextRunRelative: formatRelative(nextRefreshAt),
                upserts: "--",
                schedulerText: "Frontend refresh",
                error: null
            };
        }
        return {
            lastSync: formatTimestamp(mispStatus.last_sync_completed_at ?? lastRefreshAt),
            nextRun: formatTimestamp(mispStatus.next_scheduled_run_at ?? nextRefreshAt),
            nextRunRelative: formatRelative(mispStatus.next_scheduled_run_at ?? nextRefreshAt),
            upserts: mispStatus.last_sync_upserts != null ? String(mispStatus.last_sync_upserts) : "--",
            schedulerText: mispStatus.scheduler_enabled ? "Backend scheduler" : "Frontend refresh",
            error: mispStatus.last_error
        };
    }, [lastRefreshAt, mispStatus, nextRefreshAt]);
    const visibleFeeds = useMemo(() => {
        if (region === "Global")
            return allFeeds;
        return allFeeds.filter((item) => item.region === region);
    }, [allFeeds, region]);
    const showThreatMap = activeTab === "SOC Command" || activeTab === "IOC Feed";
    const mapTitle = activeTab === "IOC Feed" ? "MISP IOC Region Map" : "SOC Threat Map";
    const workflowFailureCount = summary?.workflow_failures ?? 0;
    const workflowRunCount = summary?.workflow_runs ?? 0;
    const workflowFailureRate = workflowRunCount > 0 ? Math.round((workflowFailureCount / workflowRunCount) * 100) : 0;
    const selectedSandboxJob = useMemo(() => {
        if (!selectedSandboxJobId)
            return sandboxJobs[0] ?? null;
        return sandboxJobs.find((job) => job.sandbox_job_id === selectedSandboxJobId) ?? sandboxJobs[0] ?? null;
    }, [sandboxJobs, selectedSandboxJobId]);
    const sandboxCancelSupported = true;
    const submitSandboxUrl = async () => {
        const artefactValue = sandboxUrl.trim();
        if (!artefactValue) {
            setSandboxError("Enter an artefact before submitting to sandbox.");
            return;
        }
        if (sandboxArtifactType === "hash" || sandboxArtifactType === "file") {
            setSandboxError("Current backend supports URL/domain submissions. Hash/file routing is reserved for Azure sandbox profile.");
            return;
        }
        const normalizedUrl = sandboxArtifactType === "domain" && !/^https?:\/\//i.test(artefactValue)
            ? `https://${artefactValue}`
            : artefactValue;
        setSandboxSubmitting(true);
        setSandboxError(null);
        setSandboxSubmitMessage(null);
        try {
            const response = await fetch(`${API_BASE_URL}/integrations/sandbox/submit-url`, {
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
            if (!response.ok) {
                const detail = await response.text();
                throw new Error(detail || `Submit failed (${response.status})`);
            }
            const result = await response.json();
            setSandboxSubmitMessage(result.message);
            setSelectedSandboxJobId(result.job?.sandbox_job_id ?? null);
            setSandboxUrl("");
            const jobsResponse = await fetch(`${API_BASE_URL}/integrations/sandbox/jobs`);
            if (jobsResponse.ok) {
                const jobs = await jobsResponse.json();
                setSandboxJobs(jobs);
            }
        }
        catch (error) {
            const message = error instanceof Error ? error.message : "Sandbox submission failed";
            setSandboxError(message);
        }
        finally {
            setSandboxSubmitting(false);
        }
    };
    const cancelSandboxJob = async (jobId) => {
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
                const jobs = await jobsResponse.json();
                setSandboxJobs(jobs);
            }
        }
        catch (error) {
            const message = error instanceof Error ? error.message : "Sandbox cancel failed";
            setSandboxError(message);
        }
    };
    return (_jsxs("div", { className: "wm-shell", children: [_jsxs("header", { className: "wm-header", children: [_jsxs("div", { className: "brand-wrap", children: [_jsx("span", { className: "brand-mark", children: "SOC" }), _jsxs("div", { children: [_jsx("h1", { children: "SOC Monitor" }), _jsx("p", { children: "Curated Operations Grid" })] })] }), _jsxs("div", { className: "header-controls", children: [_jsx("span", { className: "live-pill", children: "LIVE" }), _jsxs("select", { value: customer, onChange: (e) => setCustomer(e.target.value), children: [_jsx("option", { children: "All Customers" }), _jsx("option", { children: "Customer A" }), _jsx("option", { children: "Customer B" })] }), _jsxs("select", { value: region, onChange: (e) => setRegion(e.target.value), children: [_jsx("option", { children: "Global" }), _jsx("option", { children: "US" }), _jsx("option", { children: "EU" }), _jsx("option", { children: "APAC" })] })] })] }), _jsxs("div", { className: "wm-main", children: [_jsxs("aside", { className: "left-rail", children: [_jsx("h2", { children: "Views" }), _jsx("nav", { children: panelTabs.map((tab) => (_jsx("button", { className: tab === activeTab ? "rail-btn active" : "rail-btn", onClick: () => setActiveTab(tab), children: tab }, tab))) }), _jsxs("div", { className: "rail-card", children: [_jsx("h3", { children: "Risk Rank" }), _jsxs("ol", { children: [_jsxs("li", { children: ["MISP IOC Pressure \u00B7 ", allFeeds.length] }), _jsxs("li", { children: ["High/Critical IOC Load \u00B7 ", kpis[1].value] }), _jsxs("li", { children: ["Critical IOC Exposure \u00B7 ", kpis[2].value] })] })] }), _jsxs("div", { className: "rail-card integration-card", children: [_jsx("h3", { children: "MISP Integration Flow" }), _jsx("p", { children: activeView.focus }), _jsx("div", { className: "integration-flow", children: activeView.pipeline.map((step) => (_jsx("span", { className: "integration-step", children: step }, step))) })] })] }), _jsxs("section", { className: "center-stage", children: [_jsxs("div", { className: "stage-top", children: [_jsx("h2", { children: activeTab }), _jsx("p", { children: activeView.headline })] }), _jsx("div", { className: "kpi-grid", children: kpis.map((kpi) => (_jsxs("article", { className: "kpi-card", children: [_jsx("span", { children: kpi.label }), _jsx("strong", { children: kpi.value }), _jsxs("em", { children: [kpi.delta, " today"] })] }, kpi.label))) }), showThreatMap ? (_jsxs("div", { className: "map-panel", children: [_jsxs("div", { className: "panel-head", children: [_jsx("h3", { children: mapTitle }), _jsxs("div", { className: "panel-head-right", children: [_jsx("span", { children: region }), _jsxs("div", { className: "map-mode-toggle", "aria-label": "Map mode toggle", children: [_jsx("button", { className: mapMode === "2D" ? "map-mode-btn active" : "map-mode-btn", onClick: () => setMapMode("2D"), children: "2D" }), _jsx("button", { className: mapMode === "3D" ? "map-mode-btn active" : "map-mode-btn", onClick: () => setMapMode("3D"), children: "3D" })] })] })] }), _jsx("div", { className: "map-canvas", children: _jsx(Suspense, { fallback: _jsx("div", { className: "map-loading", children: "Loading map..." }), children: mapMode === "2D" ? _jsx(SocMap, { points: visibleFeeds }) : _jsx(SocGlobe, { points: visibleFeeds }) }) }), activeTab === "IOC Feed" ? (_jsx("p", { className: "map-note", children: "IOC positions are currently estimated from feed region metadata (US/EU/APAC/Global), not precise IP geolocation." })) : null] })) : (_jsxs("div", { className: "map-panel context-main-panel", children: [_jsx("div", { className: "panel-head", children: _jsxs("h3", { children: [activeTab, " Operational Panel"] }) }), _jsx("div", { className: "context-main-content", children: activeTab === "Sandbox" ? (_jsxs("div", { className: "sandbox-legacy-layout", children: [_jsxs("article", { className: "panel sandbox-panel sandbox-submit-panel", children: [_jsx("h3", { children: "New Submission" }), _jsxs("div", { className: "sandbox-form-grid", children: [_jsxs("label", { children: [_jsx("span", { children: "Artifact type" }), _jsxs("select", { value: sandboxArtifactType, onChange: (e) => setSandboxArtifactType(e.target.value), children: [_jsx("option", { value: "url", children: "url" }), _jsx("option", { value: "domain", children: "domain" }), _jsx("option", { value: "hash", children: "hash" }), _jsx("option", { value: "file", children: "file" })] })] }), _jsxs("label", { children: [_jsx("span", { children: "Requested engine" }), _jsxs("select", { value: sandboxRequestedEngine, onChange: (e) => setSandboxRequestedEngine(e.target.value), children: [_jsx("option", { value: "auto", children: "auto" }), _jsx("option", { value: "cape", children: "cape" }), _jsx("option", { value: "azure", children: "azure" }), _jsx("option", { value: "isolated", children: "isolated" }), _jsx("option", { value: "fallback", children: "fallback" })] })] }), _jsxs("label", { className: "sandbox-form-span-2", children: [_jsx("span", { children: sandboxArtifactType === "domain" ? "Domain" : "URL" }), _jsx("input", { type: "text", placeholder: sandboxArtifactType === "domain" ? "example.org" : "https://example.org/test", value: sandboxUrl, onChange: (e) => setSandboxUrl(e.target.value) })] }), _jsxs("label", { className: "sandbox-form-span-2", children: [_jsx("span", { children: "Artifact name" }), _jsx("input", { type: "text", placeholder: "Sample label", value: sandboxArtifactName, onChange: (e) => setSandboxArtifactName(e.target.value) })] }), _jsxs("label", { children: [_jsx("span", { children: "Submitted by" }), _jsx("input", { type: "text", value: sandboxSubmittedBy, onChange: (e) => setSandboxSubmittedBy(e.target.value) })] }), _jsxs("label", { children: [_jsx("span", { children: "Customer ID" }), _jsx("input", { type: "text", value: sandboxCustomerId, onChange: (e) => setSandboxCustomerId(e.target.value) })] }), _jsxs("label", { className: "sandbox-form-span-2", children: [_jsx("span", { children: "Source case ID" }), _jsx("input", { type: "text", value: sandboxSourceCaseId, onChange: (e) => setSandboxSourceCaseId(e.target.value) })] }), _jsxs("label", { className: "sandbox-flag", children: [_jsx("input", { type: "checkbox", checked: sandboxSensitive, onChange: (e) => setSandboxSensitive(e.target.checked) }), "Sensitive"] })] }), _jsx("p", { className: "sandbox-helper", children: "Submit a harmless test URL." }), _jsx("button", { className: "sandbox-submit-btn", onClick: () => void submitSandboxUrl(), disabled: sandboxSubmitting, children: sandboxSubmitting ? "Submitting..." : "Submit to Sandbox" }), sandboxSubmitMessage ? _jsx("p", { className: "sandbox-success", children: sandboxSubmitMessage }) : null, sandboxError ? _jsx("p", { className: "sandbox-error", children: sandboxError }) : null] }), _jsxs("article", { className: "panel sandbox-panel", children: [_jsx("h3", { children: "Engine Status" }), _jsx("p", { className: "sandbox-status-text", children: sandboxStatus?.detail ?? "Waiting for sandbox status." })] }), _jsxs("article", { className: "panel sandbox-panel", children: [_jsx("h3", { children: "Submissions" }), _jsx("div", { className: "sandbox-job-list", children: sandboxJobs.length === 0 ? (_jsx("p", { className: "source-empty", children: "No sandbox submissions yet." })) : (sandboxJobs.slice(0, 12).map((job) => (_jsxs("button", { className: selectedSandboxJob?.sandbox_job_id === job.sandbox_job_id ? "sandbox-job-item sandbox-job-item-active" : "sandbox-job-item", onClick: () => setSelectedSandboxJobId(job.sandbox_job_id), children: [_jsxs("div", { className: "sandbox-job-head", children: [_jsx("strong", { children: job.sandbox_job_id }), _jsx("span", { className: "source-tag", children: job.status })] }), _jsx("p", { children: job.url ?? job.artefact_name ?? "No artifact value" }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsxs("span", { children: ["Verdict: ", job.verdict ?? "pending"] }), _jsxs("span", { children: ["Risk: ", job.risk_score ?? "--"] })] })] }, job.sandbox_job_id)))) })] }), _jsxs("article", { className: "panel sandbox-panel", children: [_jsx("h3", { children: "Analysis Snapshot" }), _jsx("p", { className: "sandbox-status-text", children: sandboxStatus?.detail ?? "Waiting for sandbox status." }), _jsxs("div", { className: "sandbox-snapshot-grid", children: [_jsxs("div", { className: "sandbox-snapshot-item", children: [_jsx("span", { children: "Submissions" }), _jsx("strong", { children: sandboxJobs.length })] }), _jsxs("div", { className: "sandbox-snapshot-item", children: [_jsx("span", { children: "Selected" }), _jsx("strong", { children: selectedSandboxJob?.sandbox_job_id ?? "none" })] }), _jsxs("div", { className: "sandbox-snapshot-item", children: [_jsx("span", { children: "Backend" }), _jsx("strong", { children: sandboxStatus?.healthy ? "online" : "offline" })] }), _jsxs("div", { className: "sandbox-snapshot-item", children: [_jsx("span", { children: "Engine detail" }), _jsx("strong", { children: sandboxStatus?.provider ?? "--" })] })] })] }), _jsxs("article", { className: "panel sandbox-panel sandbox-form-span-2", children: [_jsx("h3", { children: "Job Detail" }), selectedSandboxJob ? (_jsxs("div", { className: "sandbox-job-detail", children: [_jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "ID" }), _jsx("strong", { children: selectedSandboxJob.sandbox_job_id })] }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "Status" }), _jsx("strong", { children: selectedSandboxJob.status })] }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "Artifact" }), _jsx("strong", { children: selectedSandboxJob.url ?? selectedSandboxJob.artefact_name ?? "--" })] }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "Verdict" }), _jsx("strong", { children: selectedSandboxJob.verdict ?? "pending" })] }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "Risk" }), _jsx("strong", { children: selectedSandboxJob.risk_score ?? "--" })] }), _jsxs("div", { className: "sandbox-job-meta", children: [_jsx("span", { children: "Provider" }), _jsx("strong", { children: sandboxStatus?.provider ?? "unconfigured" })] }), selectedSandboxJob.status.toLowerCase() !== "completed" && selectedSandboxJob.status.toLowerCase() !== "cancelled" ? (_jsx("button", { className: "sandbox-cancel-btn", onClick: () => void cancelSandboxJob(selectedSandboxJob.sandbox_job_id), disabled: !sandboxCancelSupported, title: sandboxCancelSupported ? "Cancel selected job" : "Cancel disabled by current sandbox configuration", children: "Cancel selected job" })) : null, !sandboxCancelSupported ? (_jsx("p", { className: "sandbox-helper", children: "Cancel is disabled by current local CAPE settings. Azure/custom providers can enable it." })) : null] })) : (_jsx("p", { className: "source-empty", children: "Select a submission to inspect it." }))] })] })) : (_jsxs(_Fragment, { children: [_jsxs("article", { className: "panel", children: [_jsx("h3", { children: activeView.rightRailTitle }), _jsx("p", { children: activeView.focus })] }), _jsxs("article", { className: "panel", children: [_jsx("h3", { children: "Current Scope" }), _jsx("ul", { children: activeView.pipeline.map((step) => (_jsx("li", { children: step }, step))) })] })] })) })] })), _jsxs("div", { className: "bottom-grid", children: [_jsxs("article", { className: "panel", children: [_jsx("h3", { children: "Top Risk Findings" }), _jsx("ul", { children: topFindings.length > 0 ? (topFindings.map((finding) => _jsx("li", { children: finding }, finding))) : (_jsx("li", { children: "No live IOC findings yet." })) })] }), _jsxs("article", { className: "panel", children: [_jsx("h3", { children: "Workflow Success vs Failure" }), _jsx("p", { children: workflowStats.text }), _jsx("div", { className: "bar", children: _jsx("span", { style: { width: `${workflowStats.successPct}%` } }) })] })] })] }), _jsxs("aside", { className: "right-rail", children: [_jsx("h2", { children: activeView.rightRailTitle }), activeTab === "IOC Feed" ? (_jsxs(_Fragment, { children: [_jsxs("div", { className: "sync-status", children: [_jsx("h3", { children: "MISP Sync Status" }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Scheduler" }), _jsx("strong", { children: statusSummary.schedulerText })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Last Sync" }), _jsx("strong", { children: statusSummary.lastSync })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Last Upserts" }), _jsx("strong", { children: statusSummary.upserts })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Next Run" }), _jsx("strong", { children: statusSummary.nextRun })] }), _jsx("div", { className: "sync-hint", children: statusSummary.nextRunRelative }), statusSummary.error ? _jsxs("p", { className: "sync-error", children: ["Last error: ", statusSummary.error] }) : null] }), _jsxs("div", { className: "source-counts", children: [_jsx("h3", { children: "MISP Feed Sources" }), feedSourceEntries.length > 0 ? (_jsx("div", { className: "source-tags", children: feedSourceEntries.map(([sourceName, count]) => (_jsxs("span", { className: "source-tag", children: [sourceName, " ", count] }, sourceName))) })) : (_jsx("p", { className: "source-empty", children: "Waiting for MISP source data..." }))] }), _jsx("div", { className: "feed-list", children: visibleFeeds.map((item) => (_jsxs("article", { className: "feed-item", children: [_jsxs("div", { className: "feed-top", children: [_jsx("span", { children: item.feedSource }), _jsx("span", { className: severityClass(item.severity), children: item.severity })] }), _jsx("p", { children: item.title }), _jsxs("div", { className: "feed-meta", children: [_jsx("span", { children: item.region }), _jsxs("span", { children: [item.minutesAgo, "m ago"] })] })] }, item.id))) })] })) : null, activeTab === "Threat Intel" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Cyble Reports" }), _jsx("p", { children: "Cyble-driven threat report stream will appear here as ingestion is enabled." }), _jsxs("div", { className: "source-tags", children: [_jsx("span", { className: "source-tag", children: "Provider: Cyble" }), _jsx("span", { className: "source-tag", children: "Status: Integration-ready" })] })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Intel Correlation" }), _jsx("p", { children: "Reports are normalized and correlated in SOC Monitor for severity and campaign tracking." })] })] })) : null, activeTab === "Vulnerability" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Defender Exposure" }), _jsx("p", { children: "Defender vulnerability and exposure findings will populate this queue." }), _jsxs("div", { className: "source-tags", children: [_jsx("span", { className: "source-tag", children: "Primary: Defender" }), _jsx("span", { className: "source-tag", children: "Secondary: Other tooling" })] })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Prioritization Model" }), _jsx("p", { children: "Risk scoring combines severity, exploitability, and active threat overlap from live telemetry." })] })] })) : null, activeTab === "Workflow Health" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Torq Failure Summary" }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Workflow Runs" }), _jsx("strong", { children: workflowRunCount })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Failures" }), _jsx("strong", { children: workflowFailureCount })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Failure Rate" }), _jsxs("strong", { children: [workflowFailureRate, "%"] })] })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Failure Monitoring" }), _jsx("p", { children: "Use this pane to track Torq workflow breakpoints and remediation response time." })] })] })) : null, activeTab === "Cases" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Incident Intake" }), _jsx("p", { children: "Case ingestion is mapped to incident records from ServiceNow and Halo." }), _jsxs("div", { className: "source-tags", children: [_jsx("span", { className: "source-tag", children: "ServiceNow" }), _jsx("span", { className: "source-tag", children: "Halo" })] })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Case Orchestration" }), _jsx("p", { children: "Case status, ownership, and escalation tracking will centralize here for SOC analysts." })] })] })) : null, activeTab === "SOC Command" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Cross-Platform Snapshot" }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Live IOCs" }), _jsx("strong", { children: allFeeds.length })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "High/Critical" }), _jsx("strong", { children: kpis[1].value })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Workflow Failures" }), _jsx("strong", { children: workflowFailureCount })] })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Integrated Sources" }), _jsxs("div", { className: "source-tags", children: [_jsx("span", { className: "source-tag", children: "Cyble Intel" }), _jsx("span", { className: "source-tag", children: "Defender Vuln" }), _jsx("span", { className: "source-tag", children: "Torq Health" }), _jsx("span", { className: "source-tag", children: "ServiceNow Cases" }), _jsx("span", { className: "source-tag", children: "Halo Cases" })] })] })] })) : null, activeTab === "Sandbox" ? (_jsxs("div", { className: "context-panels", children: [_jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Sandbox Link" }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Configured" }), _jsx("strong", { children: sandboxStatus?.configured ? "Yes" : "No" })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Healthy" }), _jsx("strong", { children: sandboxStatus?.healthy ? "Connected" : "Unavailable" })] }), _jsxs("div", { className: "sync-row", children: [_jsx("span", { children: "Provider" }), _jsx("strong", { children: sandboxStatus?.provider ?? "unconfigured" })] }), _jsx("p", { children: sandboxStatus?.detail ?? "Waiting for sandbox status." })] }), _jsxs("article", { className: "context-card", children: [_jsx("h3", { children: "Sandbox Flow" }), _jsxs("div", { className: "source-tags", children: [_jsx("span", { className: "source-tag", children: "Submit URL" }), _jsx("span", { className: "source-tag", children: "Detonate" }), _jsx("span", { className: "source-tag", children: "Verdict" }), _jsx("span", { className: "source-tag", children: "Publish IOC" })] })] })] })) : null] })] })] }));
}
