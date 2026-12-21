# Cloudflare Workers Rust SDK, Basyrix patch

Source: [worker 0.9.0 on crates.io](https://crates.io/crates/worker/0.9.0), upstream
[`fcc2fae203cf6d3f9f1e074713772cfafc9793e5`](https://github.com/cloudflare/workers-rs/tree/fcc2fae203cf6d3f9f1e074713772cfafc9793e5/worker),
crate SHA-256 `1d055db1ea6baa6c329730897f63ff7b6ac93c46a9f053804e497e5960eb98e3`.
Upstream source, fixtures and Apache-2.0 license are retained. The vendored SDK uses
`0.9.0+basyrix.1`; `worker-sys` and `worker-macros` still come from the registry.

The only SDK change is to remove the unmaintained `chrono` dependency and its unused
optional timezone feature. `Date` and durable-object alarms now accept the dependency-free
`basyrix-worker-clock::UnixMillis` type for absolute timestamps. Existing numeric alarm
offsets and JavaScript date handling are unchanged. `Cf::timezone_name()` still returns
Cloudflare's timezone name; this patch does not implement timezone or calendar arithmetic.

For SDK updates, re-vendor a reviewed crates.io release, verify its checksum, retain
its license, and reapply only these timestamp adapter changes if they are still needed.
Review upstream fixes rather than pinning indefinitely. Validate with host tests, the
`wasm32-unknown-unknown` workspace check and a lockfile scan for `chrono` and `chrono-tz`.
