# God’s Eye standalone toy

This launcher runs the upstream [God’s Eye View v0.3.0 release](https://github.com/bilawalsidhu/gods-eye-view/releases/tag/v0.3.0) in a separate checkout. Use Node 24.14+ on the Node 24 line or Node 26. The release includes upstream features and tooling without Basyrix patches.

```sh
toys/gods-eye/run.sh ~/gods-eye-toy doctor
toys/gods-eye/run.sh ~/gods-eye-toy dev
```

Open the loopback URL printed by Vite. The launcher uses the upstream lockfile and runs npm with a clean environment and toy-local home. Any optional provider credentials belong in the toy’s own setup. The toy has no Basyrix routes, authentication, bindings, fleet records, or GPS. Upstream map layers may contact their own data providers.

SecOps and Shield use their own maps. Deploying Basyrix does not deploy the toy.
