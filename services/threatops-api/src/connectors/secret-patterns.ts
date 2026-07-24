/**
 * Shared secret-detection patterns and finding-shaping logic used by every
 * first-party connector (github-secret-scan.ts, pastebin-scan.ts, and any
 * future one) so the classification rules and redaction behavior live in
 * exactly one place. Deliberately simple regex matching, not a full entropy/
 * ML-based secret scanner (e.g. TruffleHog/gitleaks-grade) -- good enough to
 * prove the automated ingest → correlate → score pipeline end to end; see
 * spec/03-threatops-engine.md §5 for where a real classifier would replace
 * this.
 */
import type { AIAnalysis, Asset, AssetCriticality, FindingCategory, RiskFactors, SeverityTier } from "../threat-intel";

export interface SecretPattern {
  id: string;
  name: string;
  regex: RegExp;
  category: FindingCategory;
  mitre_attack_techniques: string[];
  /** The classifier's own severity call, independent of the risk engine's numeric score (see threat-intel.ts). */
  severity: SeverityTier;
  exploitability: number; // 0-1, how quickly this credential type tends to be abused once exposed
  credential_sensitivity: number; // 0-1
  known_exploitation: boolean; // true for patterns with a well-documented history of automated abuse (bots scanning GitHub etc.)
}

// Ordered roughly by how quickly each credential type tends to be abused once public --
// AWS keys and private key blocks are scraped and used within minutes on public GitHub;
// generic tokens are lower-confidence and lower urgency.
export const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: "aws_access_key_id",
    name: "AWS Access Key ID",
    regex: /AKIA[0-9A-Z]{16}/,
    category: "cloud_credential_leak",
    mitre_attack_techniques: ["T1552.001", "T1078.004"],
    severity: "emergency",
    exploitability: 0.95,
    credential_sensitivity: 0.9,
    known_exploitation: true,
  },
  {
    id: "private_key_block",
    name: "Private Key Block (RSA/EC/OpenSSH)",
    regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    category: "credential_leak",
    mitre_attack_techniques: ["T1552.004", "T1078"],
    severity: "critical",
    exploitability: 0.85,
    credential_sensitivity: 0.95,
    known_exploitation: true,
  },
  {
    id: "github_pat",
    name: "GitHub Personal Access Token",
    regex: /gh[pousr]_[A-Za-z0-9]{36,255}/,
    category: "cloud_credential_leak",
    mitre_attack_techniques: ["T1552.001", "T1078.004"],
    severity: "critical",
    exploitability: 0.85,
    credential_sensitivity: 0.85,
    known_exploitation: true,
  },
  {
    id: "slack_token",
    name: "Slack Token",
    regex: /xox[baprs]-[0-9A-Za-z-]{10,72}/,
    category: "cloud_credential_leak",
    mitre_attack_techniques: ["T1552.001"],
    severity: "high",
    exploitability: 0.6,
    credential_sensitivity: 0.6,
    known_exploitation: false,
  },
  {
    id: "azure_storage_key_hint",
    name: "Azure Storage Connection String",
    regex: /AccountKey=[A-Za-z0-9+/]{60,}={0,2}/,
    category: "cloud_credential_leak",
    mitre_attack_techniques: ["T1552.001", "T1078.004"],
    severity: "critical",
    exploitability: 0.8,
    credential_sensitivity: 0.9,
    known_exploitation: false,
  },
  {
    id: "generic_jwt",
    name: "JSON Web Token",
    regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
    category: "cloud_credential_leak",
    mitre_attack_techniques: ["T1528"],
    severity: "high",
    exploitability: 0.5,
    credential_sensitivity: 0.5,
    known_exploitation: false,
  },
];

/** Finds the first pattern whose regex matches, and the matched substring — null if nothing matches. */
export function classifyText(text: string): { pattern: SecretPattern; match: string } | null {
  for (const pattern of SECRET_PATTERNS) {
    const match = text.match(pattern.regex);
    if (match) return { pattern, match: match[0] };
  }
  return null;
}

/** Masks a matched secret to first 4 / last 4 characters before it's ever persisted as raw_excerpt --
 * findings should be actionable evidence, not a second copy of the live credential. */
export function redactSecret(text: string, matched: string): string {
  const masked = matched.length <= 8 ? "*".repeat(matched.length) : `${matched.slice(0, 4)}${"*".repeat(matched.length - 8)}${matched.slice(-4)}`;
  return text.split(matched).join(masked);
}

const CRITICALITY_WEIGHT: Record<AssetCriticality, number> = { low: 0.3, medium: 0.6, high: 0.9 };

export function buildAIAnalysis(pattern: SecretPattern, sourceLabel: string): AIAnalysis {
  return {
    threat_category: `Public exposure — ${pattern.name}`,
    confidence: 0.85, // regex-matched, source-confirmed; not a human-verified live-credential test
    severity: pattern.severity,
    mitre_attack_techniques: pattern.mitre_attack_techniques,
    threat_actor: null,
    campaign: null,
    malware_family: null,
    credential_validity_likelihood: pattern.exploitability,
    business_impact: `A ${pattern.name} was found publicly exposed at ${sourceLabel}. If still valid, this credential type is commonly abused by automated scanning bots within minutes of exposure.`,
    recommended_actions: [
      "Revoke or rotate the exposed credential immediately",
      "Rotate any other credentials that shared the same scope or blast radius",
      "Audit recent activity for the exposed principal for signs of abuse",
      "Remove the secret from version control history, not just the current revision",
    ],
  };
}

export function buildRiskFactors(pattern: SecretPattern, asset: Asset | null): RiskFactors {
  return {
    exposure: 0.95, // publicly indexed source, not access-gated
    exploitability: pattern.exploitability,
    credential_sensitivity: pattern.credential_sensitivity,
    business_criticality: asset ? CRITICALITY_WEIGHT[asset.criticality] : 0.4,
    attack_surface: 0.6,
    threat_actor_reputation: pattern.known_exploitation ? 0.8 : 0.4, // opportunistic automated scanning, not a named actor
    known_exploitation: pattern.known_exploitation,
    recency_days: 0, // just discovered by this connector run
  };
}
