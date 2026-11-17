# Build a Basyrix integration

Use `app/basyrix-hub.mjs` from Node 20+, a Worker or another fetch-compatible runtime. No package
installation is required. The marketplace's nine content kinds share a versioned JSON manifest.
Collectors run in your infrastructure; publishing and installing a content release never executes
third-party code in Basyrix.

1. Create and test a Webhook / SDK source in Connections, then enable it.
2. Put the returned URL and one-time key in your platform's secret store.
3. Normalize stable event IDs, timestamps, severity, host and account fields.
4. Send a batch. Advance your upstream checkpoint only after **all** batches are acknowledged.
5. Publish a manifest with setup instructions, field mapping, permissions, license and secret
   references. Never include real tokens, tenant event data or private keys in a release.

```js
import { HubClient, manifest } from './basyrix-hub.mjs';
const hub = new HubClient({ url: process.env.BASYRIX_URL, key: process.env.BASYRIX_KEY });
await hub.send([{ id: 'provider-stable-id', timestamp: new Date().toISOString(),
  title: 'Example alert', severity: 'medium', alert: true, Account: 'example-user' }]);
console.log(manifest({ name: 'My integration', content: { mapping: { id: 'provider_event_id' } } }));
```

The SDK splits batches at 100 events and 240 KB, checks the 16 KiB event limit, rejects redirects
and retries network errors, 429 and 5xx responses with bounded backoff. It does not log credentials
or evidence. Partial multi-batch delivery is possible: retry the same IDs and rely on first-write
deduplication. Keep original evidence and an upstream checkpoint outside the SDK.

The curated 100 is a starting catalog, not a ranking or a claim of 100 live-tested vendor APIs.
Built-in collectors, webhook recipes and SDK recipes are labeled separately. Add new integrations
without waiting for a native collector: own the collector, publish the mapping and share versions.

Release structure: `schema_version`, `name`, `kind`, `license`, `permissions`, `execution`, `content`.
Additional extension fields are supported. Put `${secret:name}` references in configuration
examples. Releases are immutable, digest-pinned and keep their fork lineage. Community status is
different from a platform-reviewed release. Review the permissions and source before installing.
