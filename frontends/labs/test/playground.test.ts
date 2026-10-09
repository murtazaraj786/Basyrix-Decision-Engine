import { expect, it, vi } from 'vitest';
import { runCloudRequest, validateCloudRequest, validatePlan } from '../src/playground';
it('restricts requests to native in-process APIs and protects the readiness marker', () => {
  for (const path of ['https://example.invalid', '//example.invalid/a', '/a\\b', '/%2e%2e/health', '/storage/v1/b/basyrix-lab-ready', '/health']) expect(() => validateCloudRequest('gcp', { method: 'GET', path })).toThrow();
  expect(() => validateCloudRequest('gcp', { method: 'POST', path: '/compute/v1/projects/p/zones/z/instances', body: '{}' })).toThrow();
  expect(() => validateCloudRequest('aws', { method: 'POST', path: '/', service: 'ec2', body: 'Action=RunInstances' })).toThrow();
  expect(() => validateCloudRequest('azure', { method: 'PUT', path: '/subscriptions/x/providers/Microsoft.Compute/virtualMachines/x', body: '{}' })).toThrow();
  expect(() => validatePlan('aws', { name: 'large', requests: Array(13).fill({ method: 'PUT', path: '/bucket', service: 's3' }) })).toThrow();
  expect(validatePlan('aws', { name: 'test', requests: [{ method: 'PUT', path: '/engineering-storage', service: 's3' }] }).requests).toHaveLength(1);
});
it('runs requests through the given Container fetcher and evaluates real HTTP expectations', async () => {
  const fetcher = vi.fn(async (request: Request) => { expect(request.url).toBe('http://floci.internal:4566/engineering-storage/test.txt'); expect(request.headers.get('authorization')).toContain('AWS4-HMAC'); expect(request.headers.get('content-length')).toBe('5'); return new Response('hello', { status: 200 }); });
  const operation = validateCloudRequest('aws', { method: 'PUT', path: '/engineering-storage/test.txt', body: 'hello', service: 's3', expected_status: 200, expected_body: 'hello' });
  expect(await runCloudRequest('aws', operation, fetcher)).toMatchObject({ passed: true, status: 200 });
  expect(await runCloudRequest('aws', { ...operation, expected_body: 'missing' }, fetcher)).toMatchObject({ passed: false });
});
it('limits output size and never passes a text assertion on a truncated response', async () => {
  const result = await runCloudRequest('gcp', { method: 'GET', path: '/storage/v1/b', expected_body: 'hello' }, async () => new Response('hello' + 'x'.repeat(65000)));
  expect(result.truncated).toBe(true); expect(result.passed).toBe(false);
});
