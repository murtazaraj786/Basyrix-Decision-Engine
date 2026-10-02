/**
 * "Could the known chains still reach this phone?" -- iOS versions against the in-the-wild
 * mercenary exploit chains Apple has patched.
 *
 * Only chains whose fixed versions are in Apple's own advisories are listed, per iOS branch. A
 * branch that isn't listed for a chain is not claimed either way; instead, any iOS line older than
 * MIN_SUPPORTED_MAJOR is flagged as no longer receiving the full set of fixes. That is a weaker
 * statement than "vulnerable to X", and the honest one when we haven't verified a backport.
 */
import type { Device, Finding } from "../types";

interface Chain {
  name: string;
  family: string;
  cves: string[];
  /** iOS major -> first fixed version on that branch. */
  fixed: Record<number, string>;
  reference: string;
}

const CHAINS: Chain[] = [
  {
    name: "FORCEDENTRY",
    family: "Pegasus",
    cves: ["CVE-2021-30860"],
    fixed: { 12: "12.5.5", 14: "14.8" },
    reference: "https://citizenlab.ca/2021/09/forcedentry-nso-group-imessage-zero-click-exploit-captured-in-the-wild/",
  },
  {
    name: "Operation Triangulation",
    family: "Triangulation",
    cves: ["CVE-2023-32434", "CVE-2023-32435"],
    fixed: { 15: "15.7.7", 16: "16.5.1" },
    reference: "https://securelist.com/operation-triangulation/109842/",
  },
  {
    name: "BLASTPASS",
    family: "Pegasus",
    cves: ["CVE-2023-41064", "CVE-2023-41061"],
    fixed: { 15: "15.7.9", 16: "16.6.1" },
    reference: "https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/",
  },
  {
    name: "Predator exploit chain (2023)",
    family: "Predator",
    cves: ["CVE-2023-41991", "CVE-2023-41992", "CVE-2023-41993"],
    fixed: { 16: "16.7", 17: "17.0.1" },
    reference: "https://citizenlab.ca/2023/09/predator-in-the-wires-ahmed-eltantawy-targeted-with-predator-spyware-after-announcing-presidential-ambitions/",
  },
];

const MIN_SUPPORTED_MAJOR = 16;

export function parseVersion(v: string | undefined): number[] | null {
  const m = v?.trim().match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : null;
}

export function compareVersions(a: number[], b: number[]): number {
  for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0);
  return 0;
}

export function iosExposure(device: Device | undefined): Finding[] {
  const version = parseVersion(device?.os_version);
  if (!version) return [];
  const findings: Finding[] = [];
  for (const chain of CHAINS) {
    const fixed = chain.fixed[version[0]];
    if (!fixed || compareVersions(version, parseVersion(fixed)!) >= 0) continue;
    findings.push({
      id: `ios.exposure.${chain.name.toLowerCase().replace(/[^a-z0-9]+/g, "_")}`,
      kind: "exposure",
      severity: "high",
      confidence: "high",
      title: `iOS ${device!.os_version} is open to ${chain.name}`,
      detail: `${chain.name} (${chain.cves.join(", ")}) was used in the wild to install ${chain.family}. Apple fixed it in iOS ${fixed} on this branch. This doesn't mean the phone was attacked -- it means it still could be.`,
      family: chain.family,
      evidence: [{ type: "version", value: `iOS ${device!.os_version} < ${fixed}` }],
      remediation: ["Update iOS now (Settings > General > Software Update).", "If you may be a target, also turn on Lockdown Mode."],
      references: [chain.reference],
    });
  }
  if (version[0] < MIN_SUPPORTED_MAJOR) {
    findings.push({
      id: "ios.exposure.unsupported_branch",
      kind: "exposure",
      severity: "medium",
      confidence: "high",
      title: `iOS ${version[0]} no longer gets every security fix`,
      detail: "Apple ships most exploit fixes only to current iOS versions. Older lines get selective backports at best.",
      evidence: [{ type: "version", value: `iOS ${device!.os_version}` }],
      remediation: ["Update to the newest iOS your phone supports. If it can't move past this version, consider a newer phone if you may be targeted."],
    });
  }
  return findings;
}
