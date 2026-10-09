/** A native cloud API workbench. Every request is sent only to the learner's Container.
 * Plans are ordered API operations, not Terraform and not a shell. HTTP expectations
 * provide functional tests; successful writes are journaled for idle restart recovery.
 */
import { AwsClient } from 'aws4fetch';
import type { Provider } from './catalog';
import { PORTS, type LabFetch } from './engine';
export interface CloudRequest { target?: string; method: string; path: string; body?: string; content_type?: string; service?: string; expected_status?: number; expected_body?: string }
export interface DeploymentPlan { name: string; requests: CloudRequest[] }
export const PLAYGROUND_RECIPES: Record<Provider, DeploymentPlan> = {
  aws: { name: 'S3 deployment and object round-trip', requests: [
    { method: 'PUT', path: '/engineering-storage', service: 's3', expected_status: 200 },
    { method: 'PUT', path: '/engineering-storage/hello.txt', service: 's3', body: 'Hello from Basyrix Labs', content_type: 'text/plain', expected_status: 200 },
    { method: 'GET', path: '/engineering-storage/hello.txt', service: 's3', expected_status: 200, expected_body: 'Hello from Basyrix Labs' },
  ] },
  gcp: { name: 'Deploy a custom VPC and verify its configuration', requests: [
    { method: 'POST', path: '/compute/v1/projects/floci-local/global/networks', body: JSON.stringify({ name: 'engineering-network', autoCreateSubnetworks: false }), expected_status: 200 },
    { method: 'GET', path: '/compute/v1/projects/floci-local/global/networks/engineering-network', expected_status: 200, expected_body: 'engineering-network' },
  ] },
  azure: { name: 'Deploy a network security group and verify it', requests: [
    { method: 'PUT', path: '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Network/networkSecurityGroups/engineering-nsg?api-version=2023-09-01', body: JSON.stringify({ location: 'eastus', properties: { securityRules: [] } }), expected_status: 200 },
    { method: 'GET', path: '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Network/networkSecurityGroups/engineering-nsg?api-version=2023-09-01', expected_status: 200, expected_body: 'engineering-nsg' },
  ] },
  oci: { name: 'Deploy an object bucket and verify private access', requests: [
    { method: 'POST', path: '/n/floci-local/b', body: JSON.stringify({ compartmentId: 'ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000', name: 'engineering-storage', publicAccessType: 'NoPublicAccess' }), expected_status: 200 },
    { method: 'GET', path: '/n/floci-local/b/engineering-storage', expected_status: 200, expected_body: 'NoPublicAccess' },
  ] },
};
const awsServices = ['s3', 'sqs', 'dynamodb', 'iam', 'ec2', 'kms', 'sts', 'cloudtrail'];
export function validateCloudRequest(provider: Provider, input: any): CloudRequest {
  if (!input || !['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(input.method)) throw new Error('Choose an HTTP method');
  if (typeof input.path !== 'string' || input.path.length > 1000 || !input.path.startsWith('/') || input.path.startsWith('//') || /[\\\r\n\x00]/.test(input.path)) throw new Error('Use a relative cloud API path');
  const parsed = new URL(input.path, 'http://floci.internal');
  if (parsed.origin !== 'http://floci.internal' || parsed.hash || parsed.username || parsed.password || decodeURIComponent(parsed.pathname).includes('..') || /basyrix[-_]ready|basyrix-lab-ready/i.test(decodeURIComponent(input.path))) throw new Error('This API path is reserved or invalid');
  // Keep the workbench on documented in-process cloud APIs. Container/admin endpoints
  // and Docker-backed runtimes are not exposed by this gateway.
  const allowed = provider === 'aws' ? (input.service === 's3' ? !/^\/(health|actuator|_)/.test(parsed.pathname) : parsed.pathname === '/' || input.service === 'sqs')
    : provider === 'gcp' ? /^\/(storage|upload\/storage|download\/storage|compute|iam|v1\/projects|v1\/organizations)\//.test(parsed.pathname)
    : provider === 'azure' ? /^\/subscriptions\//i.test(parsed.pathname) && !/Microsoft\.(Compute|ContainerService|App)|virtualMachines|managedClusters/i.test(parsed.pathname)
    : /^\/(n\/|20160918\/(compartments|groups|users|policies|vcns|subnets|securityLists|routeTables|internetGateways))/.test(parsed.pathname);
  if (provider === 'gcp' && parsed.pathname.startsWith('/compute/') && !/\/(networks|subnetworks|firewalls|routes)(\/|$)/.test(parsed.pathname)) throw new Error('Use an in-process network API in the hosted playground');
  if (!allowed || provider === 'aws' && !awsServices.includes(input.service)) throw new Error('Choose a supported in-process cloud API');
  if (provider === 'aws' && input.service === 'ec2' && !/^(Describe|CreateVpc$|DeleteVpc$|CreateSubnet$|DeleteSubnet$|CreateSecurityGroup$|DeleteSecurityGroup$|AuthorizeSecurityGroup|RevokeSecurityGroup|CreateTags$|DeleteTags$)/.test(new URLSearchParams(input.body ?? '').get('Action') ?? '')) throw new Error('This EC2 operation needs a runtime outside the hosted playground');
  if (typeof input.body !== 'undefined' && (typeof input.body !== 'string' || new TextEncoder().encode(input.body).byteLength > 8000 || ['GET', 'HEAD'].includes(input.method))) throw new Error('Use a text request body up to 8 KB on a write method');
  const content_type = input.content_type ?? 'application/json';
  if (!['application/json', 'application/xml', 'application/x-www-form-urlencoded', 'text/plain', 'application/x-amz-json-1.0', 'application/x-amz-json-1.1'].includes(content_type)) throw new Error('Unsupported request content type');
  if (input.expected_status !== undefined && (!Number.isInteger(input.expected_status) || input.expected_status < 100 || input.expected_status > 599)) throw new Error('Expected status must be an HTTP status code');
  if (input.expected_body !== undefined && (typeof input.expected_body !== 'string' || input.expected_body.length > 500)) throw new Error('Expected response text must be at most 500 characters');
  if (input.target !== undefined && (provider !== 'aws' || typeof input.target !== 'string' || !/^(DynamoDB_20120810|TrentService|com\.amazonaws\.cloudtrail\.v20131101\.CloudTrail_20131101)\.[A-Za-z]+$/.test(input.target))) throw new Error('Unsupported AWS JSON API target');
  return { target: input.target, method: input.method, path: input.path, body: input.body, service: provider === 'aws' ? input.service : undefined, content_type, expected_status: input.expected_status, expected_body: input.expected_body };
}
export function validatePlan(provider: Provider, input: any): DeploymentPlan {
  if (!input || typeof input.name !== 'string' || !input.name.trim() || input.name.length > 100 || !Array.isArray(input.requests) || input.requests.length < 1 || input.requests.length > 12) throw new Error('A deployment plan needs a name and 1 to 12 API requests');
  return { name: input.name, requests: input.requests.map((request: any) => validateCloudRequest(provider, request)) };
}
export async function runCloudRequest(provider: Provider, operation: CloudRequest, fetcher: LabFetch) {
  const headers: Record<string, string> = operation.body === undefined ? {} : { 'content-type': operation.content_type ?? 'application/json' };
  if (operation.target) headers['x-amz-target'] = operation.target;
  if (operation.body !== undefined) headers['content-length'] = String(new TextEncoder().encode(operation.body).byteLength);
  let request = new Request(`http://floci.internal:${PORTS[provider]}${operation.path}`, { method: operation.method, headers, body: operation.body });
  if (provider === 'aws') request = await new AwsClient({ accessKeyId: 'lab', secretAccessKey: 'lab', service: operation.service, region: 'us-east-1', retries: 0 }).sign(request);
  const response = await fetcher(request);
  const reader = response.body?.getReader(); let body = '', size = 0, truncated = false; const decoder = new TextDecoder();
  if (reader) for (;;) { const part = await reader.read(); if (part.done) break; size += part.value.byteLength; if (size > 64000) { truncated = true; await reader.cancel(); break; } body += decoder.decode(part.value, { stream: true }); }
  body += decoder.decode();
  const passed = (operation.expected_status === undefined ? response.ok : response.status === operation.expected_status) && (operation.expected_body === undefined || !truncated && body.includes(operation.expected_body));
  return { status: response.status, body, truncated, passed, expected_status: operation.expected_status, expected_body: operation.expected_body };
}

/** Only a private readiness marker is created in a new engineering account. */
export async function seedPlayground(provider: Provider, fetcher: LabFetch) {
  const requests: CloudRequest[] = provider === 'aws' ? [
    { method: 'PUT', path: '/basyrix-lab-bucket', service: 's3' },
    { method: 'PUT', path: '/basyrix-lab-bucket/_basyrix_ready', service: 's3', body: 'ready' },
  ] : provider === 'gcp' ? [{ method: 'POST', path: '/storage/v1/b?project=floci-local', body: JSON.stringify({ name: 'basyrix-lab-ready', iamConfiguration: { uniformBucketLevelAccess: { enabled: true } } }) }]
    : provider === 'azure' ? [
      { method: 'PUT', path: '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab?api-version=2021-04-01', body: JSON.stringify({ location: 'eastus' }) },
      { method: 'PUT', path: '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Network/networkSecurityGroups/basyrix-lab-ready?api-version=2023-09-01', body: JSON.stringify({ location: 'eastus', properties: { securityRules: [] } }) },
    ] : [{ method: 'POST', path: '/n/floci-local/b', body: JSON.stringify({ compartmentId: 'ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000', name: 'basyrix-lab-ready', publicAccessType: 'NoPublicAccess' }) }];
  for (const request of requests) {
    const result = await runCloudRequest(provider, request, fetcher);
    if (result.status >= 400 && result.status !== 409) throw new Error(`Playground startup returned HTTP ${result.status}`);
  }
}

export async function invalidateReadiness(provider: Provider, fetcher: LabFetch) {
  const path = provider === 'aws' ? '/basyrix-lab-bucket/_basyrix_ready'
    : provider === 'gcp' ? '/storage/v1/b/basyrix-lab-ready'
    : provider === 'azure' ? '/subscriptions/00000000-0000-0000-000000000001/resourceGroups/basyrix-lab/providers/Microsoft.Network/networkSecurityGroups/basyrix-lab-ready?api-version=2023-09-01'
    : '/n/floci-local/b/basyrix-lab-ready';
  const result = await runCloudRequest(provider, { method: 'DELETE', path, service: provider === 'aws' ? 's3' : undefined }, fetcher);
  if (result.status >= 400 && result.status !== 404) throw new Error('Could not reset the lab readiness marker');
}
