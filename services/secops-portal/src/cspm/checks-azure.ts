/** Azure ARM configuration checks. Reader access is sufficient for management-plane inventory. */
import type { AzureApi } from "./azure";
import { isolated, runChecks, verdict, type CloudCheck } from "./rest";

export interface AzureContext { api: AzureApi; subscription: string; regions: string[] }
const check = (id: string, title: string, severity: CloudCheck<AzureContext>["severity"], service: string, cis: string, remediation: string, run: CloudCheck<AzureContext>["run"]): CloudCheck<AzureContext> => ({ id, title, severity, service, cis, remediation, run });
const inRegions = (r: any, regions: string[]) => !r.location || regions.includes(String(r.location).toLowerCase());
function adminPort(value: string): boolean {
  if (value === "*") return true;
  const [from, to] = value.split("-").map(Number);
  return [22, 3389].some((n) => from <= n && (to ?? from) >= n);
}
function openRule(rule: any): boolean {
  const p = rule.properties ?? rule;
  const sources = [p.sourceAddressPrefix, ...(p.sourceAddressPrefixes ?? [])];
  const ports = [p.destinationPortRange, ...(p.destinationPortRanges ?? [])];
  return p.direction === "Inbound" && p.access === "Allow" && (p.protocol === "Tcp" || p.protocol === "*")
    && sources.some((s) => ["*", "Internet", "0.0.0.0/0"].includes(s)) && ports.some((v) => typeof v === "string" && adminPort(v));
}
const broadFirewall = (r: any) => (r.properties?.startIpAddress ?? r.startIpAddress) === "0.0.0.0" && (r.properties?.endIpAddress ?? r.endIpAddress) === "255.255.255.255";
export const AZURE_CHECKS: CloudCheck<AzureContext>[] = [
  check("azure-nsg-admin", "Public NSG administrative ports", "critical", "Network", "6.1, 6.2", "Restrict inbound SSH and RDP rules to approved source addresses.", async ({ api, regions }) => {
    const groups = (await api.resources("Microsoft.Network", "networkSecurityGroups", "2023-09-01")).filter((r) => inRegions(r, regions));
    return groups.map((g) => verdict(g.id ?? g.name, (g.properties?.securityRules ?? []).some(openRule), "Inbound rule allows Internet access to SSH, RDP, or all ports"));
  }),
  ...([
    ["sql", "Microsoft.Sql", "servers", "2021-11-01"],
    ["postgres", "Microsoft.DBforPostgreSQL", "flexibleServers", "2023-06-01-preview"],
    ["mysql", "Microsoft.DBforMySQL", "flexibleServers", "2023-06-30"],
  ] as const).map(([kind, provider, type, version]) => check(`azure-${kind}-firewall`, `${kind === "sql" ? "SQL" : kind === "postgres" ? "PostgreSQL" : "MySQL"} public firewall`, "critical", kind === "sql" ? "SQL" : kind === "postgres" ? "PostgreSQL" : "MySQL", "4.1", "Remove the 0.0.0.0 to 255.255.255.255 firewall range.", async ({ api, regions }) => {
    const out = [];
    for (const server of (await api.resources(provider, type, version)).filter((r) => inRegions(r, regions))) {
      out.push(await isolated(server.id ?? server.name, async () => {
        const rules = await api.children(server.id, "firewallRules", version);
        return verdict(server.id ?? server.name, rules.some(broadFirewall), "Firewall permits the entire IPv4 address space");
      }));
    }
    return out;
  })),
  check("azure-vault-recovery", "Key Vault recovery protection", "high", "Key Vault", "8.1, 8.2", "Enable soft delete and purge protection on Key Vault.", async ({ api, regions }) => (await api.resources("Microsoft.KeyVault", "vaults", "2023-07-01")).filter((r) => inRegions(r, regions)).map((v) => verdict(v.id ?? v.name, !v.properties?.enableSoftDelete || !v.properties?.enablePurgeProtection, `Soft delete ${!!v.properties?.enableSoftDelete}; purge protection ${!!v.properties?.enablePurgeProtection}`))),
  check("azure-storage-https", "Storage account requires HTTPS", "high", "Storage", "3.1", "Enable secure transfer required on the storage account.", async ({ api, regions }) => (await api.resources("Microsoft.Storage", "storageAccounts", "2023-01-01")).filter((r) => inRegions(r, regions)).map((a) => verdict(a.id ?? a.name, !a.properties?.supportsHttpsTrafficOnly, "Secure transfer " + (a.properties?.supportsHttpsTrafficOnly ? "required" : "not required")))),
  check("azure-blob-public", "Public blob containers", "critical", "Storage", "3.7", "Set container public access to None.", async ({ api, regions }) => {
    const out = [];
    for (const account of (await api.resources("Microsoft.Storage", "storageAccounts", "2023-01-01")).filter((r) => inRegions(r, regions))) {
      if (account.properties?.allowBlobPublicAccess === false) {
        out.push(verdict(account.id ?? account.name, false, "Account blocks public blob access"));
        continue;
      }
      if (account.properties?.allowBlobPublicAccess === true) out.push(verdict(account.id ?? account.name, true, "Account allows public blob access"));
      try {
        const containers = await api.children(account.id, "blobServices/default/containers", "2023-01-01");
        for (const container of containers) out.push(verdict(container.id ?? `${account.name}/${container.name}`, !["None", "none", null, undefined].includes(container.properties?.publicAccess), `Public access ${container.properties?.publicAccess ?? "None"}`));
      } catch (e) { out.push({ resource: account.id ?? account.name, status: "error" as const, detail: e instanceof Error ? e.message : String(e) }); }
    }
    return out;
  }),
];
export const runAzureChecks = (ctx: AzureContext) => runChecks(AZURE_CHECKS, ctx);
