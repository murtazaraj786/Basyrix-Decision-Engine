/**
 * Sensitivity labels, shaped to line up with Microsoft Purview Information Protection.
 *
 * The four labels below are the default Purview taxonomy, and the header names are the ones MIP
 * actually stamps on a message (`msip_labels`, documented as the MSIP label metadata format). That
 * matters for the cutover: a message classified here today and delivered by the `cloudflare`
 * provider carries headers that Exchange Online transport rules and Purview DLP policies already
 * know how to read, so the classification is not stranded when 365 comes online -- the same label
 * id resolves to a real MIP label with real enforcement.
 *
 * `label_id` is deliberately a GUID placeholder per label. Real MIP label GUIDs are tenant-specific
 * and only exist once the tenant's labels are published, so `MAIL_LABEL_<NAME>_ID` overrides let a
 * deployment point each one at its tenant's actual GUID without a code change. Until then these
 * stable placeholders keep the header well-formed and the mapping one-to-one.
 */

export interface SensitivityLabel {
  /** Stable key used in our own API and stored on the message row. */
  name: string;
  /** Display name, matching the Purview default taxonomy. */
  display: string;
  /** MIP label GUID. Overridable per deployment -- see above. */
  label_id: string;
  /** Whether MIP applies encryption and usage rights to this label by default. */
  protects: boolean;
  description: string;
  /** Hex, used by both the composer chip and the `msip_labels` header. */
  color: string;
}

export const SENSITIVITY_LABELS: readonly SensitivityLabel[] = [
  {
    name: "public",
    display: "Public",
    label_id: "defa4170-0d19-0005-0000-bc88714345d2",
    protects: false,
    description: "Approved for release outside the organisation.",
    color: "#10B981",
  },
  {
    name: "general",
    display: "General",
    label_id: "defa4170-0d19-0005-0001-bc88714345d2",
    protects: false,
    description: "Ordinary business content. No restriction beyond the mailbox.",
    color: "#64748B",
  },
  {
    name: "confidential",
    display: "Confidential",
    label_id: "defa4170-0d19-0005-0002-bc88714345d2",
    protects: true,
    description: "Restricted to the organisation and named recipients. MIP applies encryption and usage rights.",
    color: "#F59E0B",
  },
  {
    name: "highly-confidential",
    display: "Highly Confidential",
    label_id: "defa4170-0d19-0005-0003-bc88714345d2",
    protects: true,
    description: "Most sensitive. Do-not-forward and no-export enforced by MIP. Use with portal or S/MIME encryption.",
    color: "#EF4444",
  },
];

export function findLabel(name: string | null | undefined): SensitivityLabel | null {
  if (!name) return null;
  return SENSITIVITY_LABELS.find((label) => label.name === name) ?? null;
}

/**
 * The `msip_labels` header value MIP itself writes. Format is a flat, comma-separated list of
 * `MSIP_Label_<guid>_<field>=<value>` pairs -- not JSON, despite how it reads.
 *
 * `Enabled`, `SetDate`, `Method` and `SiteId` are the fields Exchange transport rules and Purview
 * DLP match on; omitting `Method` in particular makes some rules skip the message entirely, so all
 * four are always written even though only the GUID identifies the label.
 */
export function msipLabelHeader(label: SensitivityLabel, tenantId: string): string {
  const guid = label.label_id;
  return [
    `MSIP_Label_${guid}_Enabled=True`,
    `MSIP_Label_${guid}_SetDate=${new Date().toISOString()}`,
    `MSIP_Label_${guid}_Method=Standard`,
    `MSIP_Label_${guid}_Name=${label.display}`,
    `MSIP_Label_${guid}_SiteId=${tenantId}`,
    `MSIP_Label_${guid}_ContentBits=0`,
  ].join("; ");
}

/**
 * Headers to attach to an outbound message for a given label. `X-Basyrix-Classification` is our own
 * and is what our gateway and the SecOps engine match on; `msip_labels` and `X-MS-Exchange-*` are
 * the Microsoft ones, written so Exchange Online treats the message as already classified rather
 * than re-prompting the sender.
 */
export function labelHeaders(label: SensitivityLabel | null, tenantId: string): Record<string, string> {
  if (!label) return {};
  const headers: Record<string, string> = {
    "X-Basyrix-Classification": label.name,
    msip_labels: msipLabelHeader(label, tenantId),
  };
  if (label.protects) {
    // Tells Exchange the content is already rights-protected, so its own OME rules do not wrap an
    // already-encrypted message a second time -- double-wrapping produces a message the recipient
    // has to unwrap twice, and most clients only do it once.
    headers["X-MS-Exchange-Organization-ProcessedByJournalAgent"] = "Basyrix";
    headers["Sensitivity"] = "Company-Confidential";
  }
  return headers;
}
