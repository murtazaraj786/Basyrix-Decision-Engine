import React, { useState, useMemo } from "react";
import { Zap, Brain, ShieldCheck, PlayCircle, ScrollText, Lock, Code2, LayoutGrid, Plus, ArrowRightLeft, FileCheck2, BookLock, CheckCircle2, AlertTriangle } from "lucide-react";

const LANES = [
  { key: "trigger", label: "Trigger", accent: "#00D9FF" },
  { key: "reason", label: "Reason", accent: "#8B7FFF" },
  { key: "gate", label: "Gate", accent: "#FFB020" },
  { key: "action", label: "Action", accent: "#34D399" },
  { key: "audit", label: "Audit", accent: "#6B7280" },
];

const ICONS = { trigger: Zap, reason: Brain, gate: ShieldCheck, action: PlayCircle, audit: ScrollText };

const ENGINE_LABEL = {
  governance: "GovernanceOps",
  ai_ops: "AI Ops",
  secops: "SecOps",
  dataops: "DataOps",
  finops: "FinOps",
};

const POLICIES = {
  "governance.identity.auto_isolate_v2": {
    version: "2.1",
    description: "Authorizes automatic token revocation when OIDC reuse is assessed as likely credential compromise.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: ["triage.decision equals compromise", "triage.confidence gte 0.75"],
    effect: "allow",
    escalation: "soc-oncall · 15 min SLA",
    owner: "Head of SecOps",
    review_cycle: "quarterly",
    history: [
      { version: "2.0", change: "Initial auto-isolate authorization, confidence threshold 0.60", date: "2026-03-14" },
      { version: "2.1", change: "Raised confidence threshold to 0.75 after false-positive review", date: "2026-06-02" },
    ],
  },
  "governance.data.residency_enforce_v1": {
    version: "1.0",
    description: "Authorizes workload quarantine when a residency scan finds a genuine region mismatch, not a benign replica sync.",
    applies_to: ["dataops"],
    severity: "high",
    conditions: ["assess_severity.decision equals violation", "assess_severity.confidence gte 0.7"],
    effect: "allow",
    escalation: "data-governance-oncall · 30 min SLA",
    owner: "Head of Data Governance",
    review_cycle: "quarterly",
    history: [
      { version: "1.0", change: "Initial residency enforcement policy", date: "2026-04-01" },
    ],
  },
};

const CONTROLS = [
  { id: "dora.ict.art9", framework: "DORA", title: "ICT-related incident detection and response", policy: "governance.identity.auto_isolate_v2", windowHours: 24, lastEvidenceHoursAgo: 2 },
  { id: "fca.sysc.13.7", framework: "FCA_SYSC", title: "Operational risk — system security", policy: "governance.identity.auto_isolate_v2", windowHours: 24, lastEvidenceHoursAgo: 5 },
  { id: "gdpr.art44", framework: "GDPR", title: "General principle for data transfers", policy: "governance.data.residency_enforce_v1", windowHours: 24, lastEvidenceHoursAgo: 8 },
  { id: "pra.outsourcing.3.4", framework: "PRA_OUTSOURCING", title: "Data location and sub-outsourcing oversight", policy: "governance.data.residency_enforce_v1", windowHours: 24, lastEvidenceHoursAgo: 3 },
];

const FRAMEWORK_COLOR = { DORA: "#00D9FF", FCA_SYSC: "#8B7FFF", GDPR: "#34D399", PRA_OUTSOURCING: "#FFB020" };

const WORKFLOWS = {
  "wf-001": {
    name: "Suspicious OIDC token reuse → isolate + notify",
    engine_origin: "secops",
    nodes: [
      { id: "trigger", lane: "trigger", title: "sentinel.alert", subtitle: "oidc_token_anomaly", engine: "secops",
        detail: { type: "log_event", source: "sentinel.alert", filter: "alert_type: oidc_token_anomaly" } },
      { id: "triage", lane: "reason", title: "Assess token reuse", subtitle: "compromise vs benign", engine: "secops",
        detail: { prompt: "Assess whether this OIDC token reuse indicates credential compromise vs benign multi-device login.", output: "{ decision: compromise|benign, confidence: float }", rationale_required: true } },
      { id: "policy_check", lane: "gate", title: "auto_isolate_v2", subtitle: "governance.identity", engine: "governance",
        detail: { policy_ref: "governance.identity.auto_isolate_v2", on_deny: "escalate", on_allow: "isolate_action" } },
      { id: "isolate_action", lane: "action", title: "revoke_token", subtitle: "native · sentinel", engine: "secops",
        detail: { connector: "native", target: "sentinel", operation: "revoke_token", credential_mode: "thin_proxy", requires_gate: "policy_check" } },
      { id: "notify_action", lane: "action", title: "security_notify_flow", subtitle: "adapter · power_automate", engine: "secops",
        detail: { connector: "adapter", target: "power_automate.security_notify_flow", operation: "trigger", credential_mode: "thin_proxy", requires_gate: "policy_check" } },
      { id: "log", lane: "audit", title: "lineage.write", subtitle: "closes the run", engine: "secops",
        detail: { log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status", "notify_action.status"] } },
    ],
    edges: [["trigger","triage"],["triage","policy_check"],["policy_check","isolate_action"],["policy_check","notify_action"],["isolate_action","log"],["notify_action","log"]],
  },
  "wf-002": {
    name: "Data residency violation → quarantine workload",
    engine_origin: "dataops",
    nodes: [
      { id: "trigger", lane: "trigger", title: "dataops.residency_scan", subtitle: "workload_region_mismatch", engine: "dataops",
        detail: { type: "log_event", source: "dataops.residency_scan", filter: "finding: workload_region_mismatch" } },
      { id: "assess_severity", lane: "reason", title: "Assess region mismatch", subtitle: "violation vs benign sync", engine: "dataops",
        detail: { prompt: "Determine whether this region mismatch is a residency policy violation or a benign latency-based replica sync.", output: "{ decision: violation|benign, confidence: float }", rationale_required: true } },
      { id: "policy_check", lane: "gate", title: "residency_enforce_v1", subtitle: "governance.data", engine: "governance",
        detail: { policy_ref: "governance.data.residency_enforce_v1", on_deny: "escalate", on_allow: "quarantine_action" } },
      { id: "quarantine_action", lane: "action", title: "quarantine_workload", subtitle: "native · secops", engine: "secops", crossEngine: true,
        detail: { connector: "native", target: "secops", operation: "quarantine_workload", credential_mode: "thin_proxy", requires_gate: "policy_check" } },
      { id: "notify_action", lane: "action", title: "dataops_notify_workflow", subtitle: "adapter · n8n", engine: "dataops",
        detail: { connector: "adapter", target: "n8n.dataops_notify_workflow", operation: "trigger", credential_mode: "thin_proxy", requires_gate: "policy_check" } },
      { id: "log", lane: "audit", title: "lineage.write", subtitle: "closes the run", engine: "dataops",
        detail: { log_fields: ["assess_severity.rationale", "policy_check.result", "quarantine_action.status"] } },
    ],
    edges: [["trigger","assess_severity"],["assess_severity","policy_check"],["policy_check","quarantine_action"],["policy_check","notify_action"],["quarantine_action","log"],["notify_action","log"]],
  },
};

function toYaml(node) {
  const lines = [`id: ${node.id}`, `type: ${node.lane}`, `engine: ${node.engine}`];
  Object.entries(node.detail).forEach(([k, v]) => {
    if (Array.isArray(v)) {
      lines.push(`${k}:`);
      v.forEach((item) => lines.push(`  - ${item}`));
    } else {
      lines.push(`${k}: ${v}`);
    }
  });
  return lines.join("\n");
}

export default function DecisionEngineBuilder() {
  const [wfId, setWfId] = useState("wf-001");
  const [selected, setSelected] = useState("policy_check");
  const [view, setView] = useState("canvas");
  const [staleness, setStaleness] = useState({});

  const wf = WORKFLOWS[wfId];

  const controlStatus = (c) => {
    const hoursAgo = staleness[c.id] ?? c.lastEvidenceHoursAgo;
    return hoursAgo > c.windowHours ? "drift" : "compliant";
  };

  const toggleDrift = (c) => {
    setStaleness((s) => {
      const isDrifting = (s[c.id] ?? c.lastEvidenceHoursAgo) > c.windowHours;
      return { ...s, [c.id]: isDrifting ? c.lastEvidenceHoursAgo : 30 };
    });
  };

  const nodesByLane = useMemo(() => {
    const map = {};
    LANES.forEach((l) => (map[l.key] = []));
    wf.nodes.forEach((n) => map[n.lane].push(n));
    return map;
  }, [wf]);

  const selectedNode = wf.nodes.find((n) => n.id === selected) || wf.nodes[0];

  return (
    <div style={{ fontFamily: "'Inter', sans-serif", background: "#0A0C10", color: "#E8EAED", minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');
        * { box-sizing: border-box; }
        .mono { font-family: 'IBM Plex Mono', monospace; }
        button, select { cursor: pointer; font-family: inherit; }
        .node-card { transition: transform 120ms ease, border-color 120ms ease; }
        .node-card:hover { transform: translateY(-2px); }
      `}</style>

      {/* Header */}
      <div style={{ borderBottom: "1px solid #232830", padding: "16px 24px", display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ width: 28, height: 28, borderRadius: 6, background: "linear-gradient(135deg, #00D9FF, #8B7FFF)", display: "flex", alignItems: "center", justifyContent: "center" }}>
            <span style={{ fontSize: 13, fontWeight: 700, color: "#0A0C10" }}>B</span>
          </div>
          <div>
            <div style={{ fontSize: 14, fontWeight: 600, letterSpacing: 0.2 }}>Basyrix Fabric — Builder</div>
            <select
              value={wfId}
              onChange={(e) => { setWfId(e.target.value); setSelected(WORKFLOWS[e.target.value].nodes[0].id); }}
              style={{ marginTop: 2, background: "transparent", border: "none", color: "#8890A0", fontSize: 11, fontFamily: "'IBM Plex Mono', monospace", padding: 0 }}
            >
              {Object.entries(WORKFLOWS).map(([id, w]) => (
                <option key={id} value={id} style={{ background: "#14171D" }}>{id} · {w.name}</option>
              ))}
            </select>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, padding: "5px 10px", borderRadius: 6, background: "#14171D", border: "1px solid #232830" }}>
            <span className="mono" style={{ fontSize: 10.5, color: "#565D6B" }}>origin</span>
            <span className="mono" style={{ fontSize: 11.5, color: "#E8EAED", fontWeight: 500 }}>{ENGINE_LABEL[wf.engine_origin]}</span>
          </div>
          <div style={{ display: "flex", gap: 4, background: "#14171D", border: "1px solid #232830", borderRadius: 8, padding: 3 }}>
            <button onClick={() => setView("canvas")} style={{ display: "flex", alignItems: "center", gap: 6, padding: "6px 12px", borderRadius: 6, border: "none", fontSize: 12.5, fontWeight: 500, background: view === "canvas" ? "#232830" : "transparent", color: view === "canvas" ? "#E8EAED" : "#8890A0" }}>
              <LayoutGrid size={14} /> Canvas
            </button>
            <button onClick={() => setView("dsl")} style={{ display: "flex", alignItems: "center", gap: 6, padding: "6px 12px", borderRadius: 6, border: "none", fontSize: 12.5, fontWeight: 500, background: view === "dsl" ? "#232830" : "transparent", color: view === "dsl" ? "#E8EAED" : "#8890A0" }}>
              <Code2 size={14} /> DSL
            </button>
            <button onClick={() => setView("policy")} style={{ display: "flex", alignItems: "center", gap: 6, padding: "6px 12px", borderRadius: 6, border: "none", fontSize: 12.5, fontWeight: 500, background: view === "policy" ? "#232830" : "transparent", color: view === "policy" ? "#E8EAED" : "#8890A0" }}>
              <BookLock size={14} /> Policy
            </button>
            <button onClick={() => setView("compliance")} style={{ display: "flex", alignItems: "center", gap: 6, padding: "6px 12px", borderRadius: 6, border: "none", fontSize: 12.5, fontWeight: 500, background: view === "compliance" ? "#232830" : "transparent", color: view === "compliance" ? "#E8EAED" : "#8890A0" }}>
              <FileCheck2 size={14} /> Compliance
            </button>
          </div>
        </div>
      </div>

      <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
        {view === "canvas" ? (
          <>
            <div style={{ flex: 1, padding: "28px 24px", overflowX: "auto" }}>
              <div style={{ display: "flex", gap: 18, minWidth: 980 }}>
                {LANES.map((lane) => (
                  <div key={lane.key} style={{ flex: 1, minWidth: 175 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 14, paddingBottom: 8, borderBottom: `2px solid ${lane.accent}33` }}>
                      {React.createElement(ICONS[lane.key], { size: 14, color: lane.accent })}
                      <span className="mono" style={{ fontSize: 11, fontWeight: 500, color: lane.accent, textTransform: "uppercase", letterSpacing: 0.8 }}>{lane.label}</span>
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      {nodesByLane[lane.key].map((n) => (
                        <div key={n.id} className="node-card" onClick={() => setSelected(n.id)}
                          style={{ border: `1px solid ${selected === n.id ? lane.accent : (n.crossEngine ? "#FFB02066" : "#232830")}`, background: selected === n.id ? `${lane.accent}14` : "#14171D", borderRadius: 10, padding: "12px 13px", cursor: "pointer" }}>
                          {lane.key === "gate" && (
                            <div style={{ display: "flex", alignItems: "center", gap: 4, marginBottom: 6 }}>
                              <Lock size={11} color={lane.accent} />
                              <span className="mono" style={{ fontSize: 9.5, color: lane.accent, letterSpacing: 0.5 }}>HARD STOP</span>
                            </div>
                          )}
                          {n.crossEngine && (
                            <div style={{ display: "flex", alignItems: "center", gap: 4, marginBottom: 6 }}>
                              <ArrowRightLeft size={11} color="#FFB020" />
                              <span className="mono" style={{ fontSize: 9.5, color: "#FFB020", letterSpacing: 0.3 }}>CROSS-ENGINE</span>
                            </div>
                          )}
                          <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 3 }}>{n.title}</div>
                          <div className="mono" style={{ fontSize: 11, color: "#8890A0", marginBottom: 6 }}>{n.subtitle}</div>
                          <div className="mono" style={{ fontSize: 9.5, color: "#565D6B" }}>{ENGINE_LABEL[n.engine]}</div>
                        </div>
                      ))}
                      {lane.key === "action" && (
                        <button style={{ display: "flex", alignItems: "center", gap: 6, padding: "10px 12px", borderRadius: 10, border: "1px dashed #333944", background: "transparent", color: "#8890A0", fontSize: 12 }}>
                          <Plus size={13} /> Add node
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              <div style={{ marginTop: 28, padding: "12px 16px", background: "#14171D", border: "1px solid #232830", borderRadius: 10, display: "flex", alignItems: "center", gap: 8 }}>
                <ShieldCheck size={14} color="#FFB020" />
                <span style={{ fontSize: 12.5, color: "#8890A0" }}>
                  {wfId === "wf-002"
                    ? "This run originates in DataOps and dispatches into a SecOps connector — one gate, one DSL, no bespoke integration between the two engines."
                    : "Every path from a Reason lane into an Action lane must cross a Gate — enforced at parse time, not left to the author."}
                </span>
              </div>
            </div>

            <div style={{ width: 320, borderLeft: "1px solid #232830", padding: 20, background: "#0D0F13" }}>
              <div style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.8, color: "#8890A0", marginBottom: 14 }}>Inspector</div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                {React.createElement(ICONS[selectedNode.lane], { size: 16, color: LANES.find((l) => l.key === selectedNode.lane).accent })}
                <span style={{ fontSize: 15, fontWeight: 600 }}>{selectedNode.title}</span>
              </div>
              <div className="mono" style={{ fontSize: 11.5, color: "#8890A0", marginBottom: 4 }}>{selectedNode.id}</div>
              <div style={{ display: "inline-block", marginBottom: 16, padding: "3px 8px", borderRadius: 5, background: "#232830" }}>
                <span className="mono" style={{ fontSize: 10.5, color: "#C5CAD3" }}>{ENGINE_LABEL[selectedNode.engine]}</span>
              </div>
              {Object.entries(selectedNode.detail).map(([k, v]) => (
                <div key={k} style={{ marginBottom: 12 }}>
                  <div className="mono" style={{ fontSize: 10.5, color: "#565D6B", marginBottom: 3, textTransform: "uppercase", letterSpacing: 0.5 }}>{k}</div>
                  <div className="mono" style={{ fontSize: 12, color: "#C5CAD3", lineHeight: 1.5 }}>
                    {Array.isArray(v) ? v.map((item, i) => <div key={i}>· {item}</div>) : String(v)}
                  </div>
                </div>
              ))}
              {selectedNode.lane === "gate" && POLICIES[selectedNode.detail.policy_ref] && (
                <button onClick={() => setView("policy")} style={{ marginTop: 6, width: "100%", display: "flex", alignItems: "center", justifyContent: "center", gap: 6, padding: "9px 12px", borderRadius: 8, border: "1px solid #FFB02044", background: "#FFB02012", color: "#FFB020", fontSize: 12, fontWeight: 500 }}>
                  <BookLock size={13} /> Resolve full policy
                </button>
              )}
            </div>
          </>
        ) : view === "dsl" ? (
          <div style={{ flex: 1, padding: 24, overflow: "auto" }}>
            <pre className="mono" style={{ fontSize: 12.5, lineHeight: 1.7, color: "#C5CAD3", background: "#0D0F13", border: "1px solid #232830", borderRadius: 10, padding: 20 }}>
{`workflow:
  id: ${wfId}
  name: "${wf.name}"
  engine_origin: ${wf.engine_origin}
  version: "0.1"

  nodes:`}
{wf.nodes.map((n) => `\n    - ${toYaml(n).split("\n").join("\n      ")}`).join("")}
            </pre>
          </div>
        ) : view === "policy" ? (
          <div style={{ flex: 1, padding: 24, overflow: "auto" }}>
            <div style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.8, color: "#8890A0", marginBottom: 16 }}>Policy library — fail-closed on unresolved conditions</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {Object.entries(POLICIES).map(([id, p]) => (
                <div key={id} style={{ border: "1px solid #232830", borderRadius: 10, padding: 18, background: "#14171D" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                    <span className="mono" style={{ fontSize: 13, fontWeight: 600, color: "#FFB020" }}>{id}</span>
                    <span className="mono" style={{ fontSize: 10.5, padding: "2px 8px", borderRadius: 5, background: p.severity === "critical" ? "#FF5C5C22" : "#FFB02022", color: p.severity === "critical" ? "#FF5C5C" : "#FFB020" }}>{p.severity}</span>
                  </div>
                  <div style={{ fontSize: 12.5, color: "#C5CAD3", marginBottom: 12 }}>{p.description}</div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <div><div className="mono" style={{ fontSize: 10, color: "#565D6B" }}>CONDITIONS</div>{p.conditions.map((c, i) => <div key={i} className="mono" style={{ fontSize: 11.5, color: "#8890A0" }}>· {c}</div>)}</div>
                    <div><div className="mono" style={{ fontSize: 10, color: "#565D6B" }}>ESCALATION</div><div className="mono" style={{ fontSize: 11.5, color: "#8890A0" }}>{p.escalation}</div></div>
                    <div><div className="mono" style={{ fontSize: 10, color: "#565D6B" }}>OWNER</div><div className="mono" style={{ fontSize: 11.5, color: "#8890A0" }}>{p.owner}</div></div>
                    <div><div className="mono" style={{ fontSize: 10, color: "#565D6B" }}>REVIEW</div><div className="mono" style={{ fontSize: 11.5, color: "#8890A0" }}>{p.review_cycle} · v{p.version}</div></div>
                  </div>
                  <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid #232830" }}>
                    <div className="mono" style={{ fontSize: 10, color: "#565D6B", marginBottom: 8 }}>VERSION HISTORY</div>
                    {p.history.map((h, i) => (
                      <div key={i} style={{ display: "flex", gap: 10, marginBottom: 8, alignItems: "flex-start" }}>
                        <span className="mono" style={{ fontSize: 10.5, color: i === p.history.length - 1 ? "#FFB020" : "#565D6B", minWidth: 32 }}>v{h.version}</span>
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 11.5, color: "#8890A0" }}>{h.change}</div>
                          <div className="mono" style={{ fontSize: 10, color: "#565D6B" }}>{h.date}</div>
                        </div>
                      </div>
                    ))}
                    <div className="mono" style={{ fontSize: 10, color: "#565D6B", marginTop: 4 }}>rollback requires: governance.policy_change_approval</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div style={{ flex: 1, padding: 24, overflow: "auto" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
              <div style={{ fontSize: 11, textTransform: "uppercase", letterSpacing: 0.8, color: "#8890A0" }}>Compliance posture — derived from Fabric audit records, not hand-set</div>
              <span className="mono" style={{ fontSize: 10.5, color: "#565D6B" }}>click a control to simulate evidence going stale</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {CONTROLS.map((c) => {
                const status = controlStatus(c);
                const hoursAgo = staleness[c.id] ?? c.lastEvidenceHoursAgo;
                const isDrift = status === "drift";
                return (
                  <div key={c.id} onClick={() => toggleDrift(c)} style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: 14, border: `1px solid ${isDrift ? "#FF5C5C55" : "#232830"}`, borderRadius: 10, padding: "14px 16px", background: isDrift ? "#FF5C5C0C" : "#14171D" }}>
                    <div style={{ width: 6, height: 36, borderRadius: 3, background: FRAMEWORK_COLOR[c.framework] }} />
                    <div style={{ flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 3 }}>
                        <span className="mono" style={{ fontSize: 12, fontWeight: 600, color: FRAMEWORK_COLOR[c.framework] }}>{c.framework}</span>
                        <span className="mono" style={{ fontSize: 11, color: "#565D6B" }}>{c.id}</span>
                      </div>
                      <div style={{ fontSize: 12.5, color: "#C5CAD3" }}>{c.title}</div>
                      <div className="mono" style={{ fontSize: 10.5, color: "#565D6B", marginTop: 3 }}>
                        via {c.policy} · last evidence {hoursAgo}h ago (window {c.windowHours}h)
                      </div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 5, padding: "4px 10px", borderRadius: 6, background: isDrift ? "#FF5C5C1E" : "#34D39918" }}>
                      {isDrift ? <AlertTriangle size={12} color="#FF5C5C" /> : <CheckCircle2 size={12} color="#34D399" />}
                      <span className="mono" style={{ fontSize: 10.5, color: isDrift ? "#FF5C5C" : "#34D399" }}>{status}</span>
                    </div>
                  </div>
                );
              })}
            </div>
            {Object.values(staleness).some((h) => h > 24) && (
              <div style={{ marginTop: 16, padding: "12px 16px", background: "#FF5C5C12", border: "1px solid #FF5C5C33", borderRadius: 10, display: "flex", alignItems: "center", gap: 8 }}>
                <AlertTriangle size={14} color="#FF5C5C" />
                <span style={{ fontSize: 12.5, color: "#FF9E9E" }}>Drift detected — paged to the control's <span className="mono">on_drift.channel</span>. No violation occurred; the control simply stopped producing evidence, which is treated as unproven, not passing.</span>
              </div>
            )}
            <div style={{ marginTop: 12, padding: "12px 16px", background: "#14171D", border: "1px solid #232830", borderRadius: 10, fontSize: 12.5, color: "#8890A0" }}>
              One policy, multiple controls: <span className="mono" style={{ color: "#C5CAD3" }}>governance.identity.auto_isolate_v2</span> alone services both a DORA and an FCA SYSC control from the same gate check.
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
