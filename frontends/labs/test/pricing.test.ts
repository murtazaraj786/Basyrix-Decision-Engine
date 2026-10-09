import { beforeEach, describe, expect, it, vi } from 'vitest';
import { estimateCost, resetPricingCache, validateEstimate } from '../src/pricing';
beforeEach(resetPricingCache);
const input = (provider: string, service = 'compute', extra = {}) => validateEstimate({ provider, service, region: { aws: 'us-east-1', azure: 'eastus', gcp: 'us-central1', oci: 'us-ashburn-1' }[provider], ...extra });
const stub = (body: any) => vi.fn(async () => Response.json(body)) as any;
it('validates quantities and never treats an absent GCP key as a zero estimate', async () => {
  for (const extra of [{ hours: -1 }, { instances: Infinity }, { storage_gb: '100' }, { region: "x'" }, { provider: '__proto__' }]) expect(() => input('aws', 'compute', extra)).toThrow();
  const fetcher = stub({}); const result = await estimateCost(input('gcp'), {}, fetcher);
  expect(result.total_usd).toBeNull(); expect(result.status).toBe('unavailable'); expect(result.setup_required).toContain('GCP_PRICING_API_KEY'); expect(fetcher).not.toHaveBeenCalled();
});
it('uses the exact AWS Linux shape, quantities and publication date, with bounded caching', async () => {
  const fetcher = stub({ manifest: { hawkFilePublicationDate: '2026-10-01T00:00:00Z' }, regions: { 'US East (N. Virginia)': { item: { 'Instance Type': 't3.micro', 'Operating System': 'Linux', 'Pre Installed S/W': 'NA', price: '0.0104' }, other: { 'Instance Type': 'm5.large', price: '1' } } } });
  const result = await estimateCost(input('aws', 'compute', { hours: 10, instances: 2 }), {}, fetcher);
  expect(result.total_usd).toBeCloseTo(.208); expect(result.lines[0].provider_date).toContain('2026-10-01'); expect(result.lines[0].date_kind).toBe('catalog published');
  await estimateCost(input('aws'), {}, fetcher); expect(fetcher).toHaveBeenCalledOnce();
});
it('calculates graduated S3 storage tiers rather than multiplying the first price', async () => {
  const fetcher = stub({ products: { SKU: { sku: 'SKU', productFamily: 'Storage', attributes: { storageClass: 'General Purpose', volumeType: 'Standard', regionCode: 'us-east-1' } } }, terms: { OnDemand: { SKU: { offer: { effectiveDate: '2026-01-01', priceDimensions: { a: { unit: 'GB-Mo', beginRange: '0', endRange: '100', pricePerUnit: { USD: '.023' } }, b: { unit: 'GB-Mo', beginRange: '100', endRange: 'Inf', pricePerUnit: { USD: '.022' } } } } } } } });
  expect((await estimateCost(input('aws', 'storage', { storage_gb: 150 }), {}, fetcher)).total_usd).toBeCloseTo(3.4);
});
it('paginates Azure and excludes Windows and spot consumption prices', async () => {
  const base = { currencyCode: 'USD', type: 'Consumption', armRegionName: 'eastus', unitOfMeasure: '1 Hour', armSkuName: 'Standard_B1s', tierMinimumUnits: 0, skuName: 'B1s', meterName: 'B1s' };
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json({ Items: [{ ...base, productName: 'Virtual Machines Windows', retailPrice: .5 }], NextPageLink: 'https://prices.azure.com/page2' })).mockResolvedValueOnce(Response.json({ Items: [{ ...base, productName: 'Virtual Machines BS Series', retailPrice: .01 }] }));
  expect((await estimateCost(input('azure', 'compute', { hours: 100 }), {}, fetcher as any)).total_usd).toBe(1); expect(fetcher).toHaveBeenCalledTimes(2);
});
it('calculates Azure storage tiers and rejects unsafe pagination', async () => {
  const base = { currencyCode: 'USD', type: 'Consumption', armRegionName: 'eastus', unitOfMeasure: '1 GB/Month', productName: 'General Block Blob v2', skuName: 'Hot LRS', meterName: 'Hot LRS Data Stored' };
  const result = await estimateCost(input('azure', 'storage', { storage_gb: 150 }), {}, stub({ Items: [{ ...base, tierMinimumUnits: 0, retailPrice: .02 }, { ...base, tierMinimumUnits: 100, retailPrice: .01 }] }));
  expect(result.total_usd).toBeCloseTo(2.5);
  resetPricingCache(); expect((await estimateCost(input('azure'), {}, stub({ Items: [], NextPageLink: 'https://attacker.invalid/' }))).status).toBe('unavailable');
});
it('prices OCI flex CPU and RAM in their own units without Cloud@Customer confusion', async () => {
  const items = ['B93113', 'B93114', 'B96479'].map((id, index) => ({ partNumber: id, displayName: id, currencyCodeLocalizations: [{ currencyCode: 'USD', prices: [{ model: 'PAY_AS_YOU_GO', value: [.025, .0015, 99][index] }] }] }));
  const result = await estimateCost(input('oci', 'compute', { hours: 10 }), {}, stub({ lastUpdated: '2026-10-01', items }));
  expect(result.total_usd).toBeCloseTo(.37); expect(result.lines[0].date_kind).toBe('catalog updated'); expect(result.lines.map((p) => p.unit)).toEqual(['OCPU-hour', 'GB-hour']);
});
it('reads authenticated Google pages, converts USD nanos and GB to GiB, and never exposes the key', async () => {
  const sku = { description: 'Standard Storage US Central', category: { usageType: 'OnDemand' }, serviceRegions: ['us-central1'], pricingInfo: [{ effectiveTime: '2026-01-01T00:00:00Z', pricingExpression: { usageUnit: 'GiBy.mo', tieredRates: [{ startUsageAmount: 0, unitPrice: { currencyCode: 'USD', units: '0', nanos: 20000000 } }] } }] };
  const fetcher = vi.fn().mockResolvedValueOnce(Response.json({ skus: [], nextPageToken: 'next' })).mockResolvedValueOnce(Response.json({ skus: [sku] }));
  const result = await estimateCost(input('gcp', 'storage', { storage_gb: 1.073741824 }), { GCP_PRICING_API_KEY: 'private-key' }, fetcher as any);
  expect(result.total_usd).toBeCloseTo(.02); expect(fetcher.mock.calls[0][1].headers).toEqual({ 'X-Goog-Api-Key': 'private-key' }); expect(JSON.stringify(result)).not.toContain('private-key');
});
it('keeps HTTP failures, invalid rates and ambiguous products unavailable', async () => {
  expect((await estimateCost(input('aws'), {}, vi.fn(async () => new Response('', { status: 503 })) as any)).total_usd).toBeNull();
  const result = await estimateCost(input('oci'), {}, stub({ items: [] })); expect(result.total_usd).toBeNull();
});
describe.skipIf(!process.env.LIVE_PRICING)('public pricing contracts', () => {
  for (const provider of ['aws', 'azure', 'oci']) for (const service of ['compute', 'storage']) it(`${provider} ${service}`, async () => {
    const result = await estimateCost(input(provider, service), {});
    expect(result, JSON.stringify(result)).toMatchObject({ status: 'available', currency: 'USD' }); expect(result.total_usd).toBeGreaterThan(0); expect(result.lines.every((line) => line.source.startsWith('https://'))).toBe(true);
  }, 45000);
});

it('refuses provider redirects without forwarding a Google API key to another host', async () => {
  const fetcher = vi.fn(async (_url, options) => {
    expect(options.redirect).toBe('manual');
    return new Response('', { status: 302, headers: { location: 'https://untrusted.invalid/' } });
  });
  const result = await estimateCost(input('gcp'), { GCP_PRICING_API_KEY: 'private-key' }, fetcher as any);
  expect(result).toMatchObject({ status: 'unavailable', total_usd: null });
  expect(fetcher).toHaveBeenCalledOnce(); expect(JSON.stringify(result)).not.toContain('private-key');
});
