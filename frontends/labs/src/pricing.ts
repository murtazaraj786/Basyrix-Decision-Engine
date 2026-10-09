/** Live provider catalogs. Unknown rates stay unavailable; emulator activity is not a cloud bill. */
import type { Provider } from './catalog';
export interface PricingEnv { GCP_PRICING_API_KEY?: string }
export interface EstimateInput { provider: Provider; region: string; service: 'compute' | 'storage'; hours: number; instances: number; storage_gb: number }
const regions = { aws: { 'us-east-1': 'US East (N. Virginia)', 'us-west-2': 'US West (Oregon)', 'eu-west-1': 'EU (Ireland)' }, azure: { eastus: '', westus2: '', uksouth: '' }, gcp: { 'us-central1': '', 'europe-west2': '', 'asia-southeast1': '' }, oci: { 'us-ashburn-1': '', 'uk-london-1': '', 'eu-frankfurt-1': '' } };
const shapes: Record<string, string> = { aws: 'EC2 t3.micro, 2 vCPU and 1 GiB, Linux on demand', azure: 'Standard_B1s, 1 vCPU and 1 GiB, Linux pay as you go', gcp: 'N2 Standard, 2 vCPU and 8 GiB', oci: 'VM.Standard.E4.Flex, 1 OCPU and 8 GB' };
export const PRICING_OPTIONS = Object.entries(regions).map(([provider, values]) => ({ provider, regions: Object.keys(values), compute: shapes[provider], storage: 'Standard object storage capacity' }));
const cache = new Map<string, { expires: number; body: any; retrieved: string; bytes: number }>();
export function resetPricingCache() { cache.clear(); }
function quantity(value: unknown, fallback: number, max: number) {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > max) throw new Error(`Quantity must be between 0 and ${max}`);
  return value;
}
export function validateEstimate(body: any): EstimateInput {
  if (!body || !Object.hasOwn(regions, body.provider) || !Object.hasOwn(regions[body.provider as Provider], body.region) || !['compute', 'storage'].includes(body.service)) throw new Error('Choose a listed cloud, region, and service');
  return { provider: body.provider, region: body.region, service: body.service, hours: quantity(body.hours, 730, 744), instances: quantity(body.instances, 1, 1000), storage_gb: quantity(body.storage_gb, 100, 1000000) };
}
export async function estimateCost(input: EstimateInput, env: PricingEnv, fetcher: typeof fetch = fetch) {
  const retrieved: string[] = [];
  async function catalog(url: string, key?: string): Promise<any> {
    // Keys travel only in headers, never in source links, cache keys, or returned errors.
    const cacheKey = url + (key ? ':authenticated' : '');
    const cached = key ? undefined : cache.get(cacheKey);
    if (cached && cached.expires > Date.now()) { retrieved.push(cached.retrieved); return cached.body; }
    const response = await fetcher(url, { headers: key ? { 'X-Goog-Api-Key': key } : {}, signal: AbortSignal.timeout(15000), redirect: 'manual' });
    if (!response.ok) throw new Error(`Pricing provider returned HTTP ${response.status}`);
    const reader = response.body?.getReader(); if (!reader) throw new Error('Empty pricing catalog');
    let size = 0, text = ''; const decoder = new TextDecoder();
    for (;;) { const part = await reader.read(); if (part.done) break; size += part.value.byteLength; if (size > 12000000) { await reader.cancel(); throw new Error('Pricing catalog exceeded the download limit'); } text += decoder.decode(part.value, { stream: true }); }
    let body;
    try { body = JSON.parse(text + decoder.decode()); } catch { throw new Error('Pricing provider returned an invalid JSON catalog'); }
    const time = new Date().toISOString();
    // Bound isolate memory. Google catalogs can have tens of thousands of SKUs;
    // do not retain their raw pages, and retain only matching SKUs below.
    if (!key && size < 4000000) {
      let used = [...cache.values()].reduce((sum, item) => sum + item.bytes, 0);
      while (cache.size && used + size > 8000000) {
        const oldest = cache.keys().next().value!; used -= cache.get(oldest)!.bytes; cache.delete(oldest);
      }
      cache.set(cacheKey, { body, retrieved: time, expires: Date.now() + 900000, bytes: size });
    }
    retrieved.push(time); return body;
  }
  function rate(label: string, unit: string, quantity: number, usd: unknown, source: string, provider_date: string | null, date_kind = 'rate effective') {
    const value = typeof usd === 'number' ? usd : typeof usd === 'string' && usd.trim() ? Number(usd) : NaN;
    if (!Number.isFinite(value) || value < 0) throw new Error('Provider did not supply a valid USD rate');
    return { label, unit, quantity, usd: value, source, provider_date, date_kind };
  }
  const baseline = { ...input, currency: 'USD', billing: 'Public list prices before discounts, free allowances, taxes, support, CPU burst credits, request charges, disks, and data transfer. Emulator usage does not incur these cloud charges.', cache_minutes: 15 };
  if (input.provider === 'gcp' && !env.GCP_PRICING_API_KEY) return { ...baseline, status: 'unavailable', total_usd: null, lines: [], setup_required: 'Enable the Cloud Billing API in a Google Cloud project. Configure GCP_PRICING_API_KEY as a secret on the labs Worker. Restrict the key to the Cloud Billing API.', detail: 'Google pricing requires a configured API key.' };
  try {
    const { hours, instances: count, storage_gb: gb } = input;
    let rates: ReturnType<typeof rate>[] = [];
    if (input.provider === 'aws' && input.service === 'compute') {
      const region = regions.aws[input.region as keyof typeof regions.aws];
      const url = `https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/${encodeURIComponent(region)}/Linux/index.json`;
      const data = await catalog(url);
      const matches = Object.values(data.regions?.[region] ?? {}).filter((p: any) => p['Instance Type'] === 't3.micro' && p['Operating System'] === 'Linux' && p['Pre Installed S/W'] === 'NA') as any[];
      if (matches.length !== 1) throw new Error('No unique EC2 Linux on-demand rate found');
      rates = [rate('EC2 t3.micro', 'instance-hour', hours * count, matches[0].price, url, data.manifest?.hawkFilePublicationDate ?? null, 'catalog published')];
    } else if (input.provider === 'aws') {
      const url = `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/${input.region}/index.json`;
      const data = await catalog(url);
      const products = Object.values(data.products ?? {}).filter((p: any) => p.productFamily === 'Storage' && p.attributes?.storageClass === 'General Purpose' && p.attributes?.volumeType === 'Standard' && p.attributes?.regionCode === input.region) as any[];
      if (products.length !== 1) throw new Error('No unique S3 Standard storage product found');
      const terms = Object.values(data.terms?.OnDemand?.[products[0].sku] ?? {}) as any[];
      if (terms.length !== 1) throw new Error('No unique S3 on-demand term found');
      const tiers = Object.values(terms[0].priceDimensions ?? {}).filter((d: any) => d.unit === 'GB-Mo').sort((a: any, b: any) => Number(a.beginRange) - Number(b.beginRange)) as any[];
      let covered = 0;
      for (const tier of tiers) {
        const start = Number(tier.beginRange), end = tier.endRange === 'Inf' ? Infinity : Number(tier.endRange);
        if (start !== covered || !(end > start)) throw new Error('S3 pricing tiers are incomplete');
        rates.push(rate(`S3 Standard, ${start}+ GB`, 'GB-month', Math.max(0, Math.min(gb, end) - start), tier.pricePerUnit?.USD, url, terms[0].effectiveDate ?? data.publicationDate ?? null));
        covered = end; if (end >= gb) break;
      }
      if (!tiers.length || covered < gb) throw new Error('S3 pricing tiers are incomplete');
    } else if (input.provider === 'azure') {
      const filter = input.service === 'compute' ? `serviceName eq 'Virtual Machines' and armRegionName eq '${input.region}' and armSkuName eq 'Standard_B1s' and priceType eq 'Consumption'` : `serviceName eq 'Storage' and armRegionName eq '${input.region}' and skuName eq 'Hot LRS' and priceType eq 'Consumption'`;
      let url: string | null = 'https://prices.azure.com/api/retail/prices?' + new URLSearchParams({ currencyCode: 'USD', '$filter': filter });
      const source = url, items: any[] = [];
      for (let page = 0; url && page < 10; page++) {
        const data = await catalog(url); items.push(...(data.Items ?? [])); url = data.NextPageLink || null;
        if (url && new URL(url).origin !== 'https://prices.azure.com') throw new Error('Unexpected Azure pagination host');
      }
      if (url) throw new Error('Azure pricing catalog was incomplete');
      const matches = items.filter((p) => p.currencyCode === 'USD' && p.type === 'Consumption' && p.armRegionName === input.region && !/Windows|Spot|Low Priority/i.test(p.productName + ' ' + p.skuName + ' ' + p.meterName) && (input.service === 'compute' ? p.unitOfMeasure === '1 Hour' && p.armSkuName === 'Standard_B1s' : p.unitOfMeasure === '1 GB/Month' && p.meterName === 'Hot LRS Data Stored' && p.productName === 'General Block Blob v2'));
      if (input.service === 'compute') {
        if (matches.length !== 1 || Number(matches[0].tierMinimumUnits) !== 0) throw new Error('No unique supported Azure compute price found');
        rates = [rate('Standard_B1s Linux', 'instance-hour', hours * count, matches[0].retailPrice, source, matches[0].effectiveStartDate ?? null)];
      } else {
        const tiers = matches.sort((a, b) => Number(a.tierMinimumUnits) - Number(b.tierMinimumUnits));
        if (!tiers.length || Number(tiers[0].tierMinimumUnits) !== 0) throw new Error('Azure storage pricing tiers are incomplete');
        rates = tiers.map((tier, index) => {
          const start = Number(tier.tierMinimumUnits), end = index + 1 < tiers.length ? Number(tiers[index + 1].tierMinimumUnits) : Infinity;
          if (!(end > start)) throw new Error('Azure storage pricing tiers are ambiguous');
          return rate(`Blob Hot LRS, ${start}+ GB`, 'GB-month', Math.max(0, Math.min(gb, end) - start), tier.retailPrice, source, tier.effectiveStartDate ?? null);
        });
      }
    } else if (input.provider === 'oci') {
      const url = 'https://apexapps.oracle.com/pls/apex/cetools/api/v1/products/';
      const data = await catalog(url), ids = input.service === 'compute' ? ['B93113', 'B93114'] : ['B91628'];
      rates = ids.map((id) => {
        const product = (data.items ?? []).find((p: any) => p.partNumber === id);
        const prices = product?.currencyCodeLocalizations?.find((p: any) => p.currencyCode === 'USD')?.prices?.filter((p: any) => p.model === 'PAY_AS_YOU_GO' && Number(p.value) > 0);
        if (!product || prices?.length !== 1) throw new Error('No unique Oracle pay-as-you-go rate found');
        return rate(product.displayName, id === 'B93113' ? 'OCPU-hour' : id === 'B93114' ? 'GB-hour' : 'GB-month', id === 'B93113' ? hours * count : id === 'B93114' ? 8 * hours * count : gb, prices[0].value, url, data.lastUpdated ?? null, 'catalog updated');
      });
    } else {
      const service = input.service === 'compute' ? '6F81-5844-456A' : '95FF-2EF5-5EA1', source = `https://cloudbilling.googleapis.com/v1/services/${service}/skus`;
      const patterns = input.service === 'compute' ? [/^N2 Instance Core running /, /^N2 Instance Ram running /] : [/^Standard Storage /];
      let token = ''; const skus: any[] = [];
      for (let page = 0; page < 30; page++) {
        const data = await catalog(source + '?' + new URLSearchParams({ currencyCode: 'USD', pageSize: '5000', ...(token ? { pageToken: token } : {}) }), env.GCP_PRICING_API_KEY);
        skus.push(...(data.skus ?? []).filter((sku: any) => sku.serviceRegions?.includes(input.region) && patterns.some((pattern) => pattern.test(sku.description)) && sku.category?.usageType === "OnDemand")); token = data.nextPageToken || ''; if (!token) break;
      }
      if (token) throw new Error('Google pricing catalog was incomplete');
      rates = patterns.map((pattern, index) => {
        const matches = skus.filter((s) => s.serviceRegions?.includes(input.region) && pattern.test(s.description) && s.category?.usageType === 'OnDemand');
        if (matches.length !== 1) throw new Error('No unique Google regional list-price SKU found');
        const info = [...(matches[0].pricingInfo ?? [])].filter((p) => Date.parse(p.effectiveTime) <= Date.now()).sort((a, b) => Date.parse(b.effectiveTime) - Date.parse(a.effectiveTime))[0];
        const expression = info?.pricingExpression, tiers = expression?.tieredRates, unit = input.service === 'storage' ? 'GiBy.mo' : index === 0 ? 'h' : 'GiBy.h';
        if (expression?.usageUnit !== unit || tiers?.length !== 1 || Number(tiers[0].startUsageAmount ?? 0) !== 0 || tiers[0].unitPrice?.currencyCode !== 'USD') throw new Error('Google SKU uses an unsupported pricing unit or tier');
        const price = Number(tiers[0].unitPrice.units ?? 0) + Number(tiers[0].unitPrice.nanos ?? 0) / 1e9;
        return rate(matches[0].description, input.service === 'storage' ? 'GiB-month' : index === 0 ? 'vCPU-hour' : 'GiB-hour', input.service === 'storage' ? gb / 1.073741824 : hours * count * (index === 0 ? 2 : 8), price, source, info.effectiveTime);
      });
    }
    const lines = rates.map((r) => ({ ...r, cost_usd: r.quantity * r.usd }));
    return { ...baseline, status: 'available', lines, total_usd: lines.reduce((sum, r) => sum + r.cost_usd, 0), retrieved_at: retrieved.sort()[0] };
  } catch (error) { return { ...baseline, status: 'unavailable', total_usd: null, lines: [], detail: error instanceof Error ? error.message : 'Live pricing unavailable' }; }
}
