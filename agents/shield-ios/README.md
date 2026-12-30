# Shield iOS file fingerprint scan foundation

There is no signed or distributed iOS Shield app in this repository. Apple's distribution identity,
provisioning, trusted signing, App Store review, physical validation and a vetted catalogue/update
pipeline remain release prerequisites. This package offers an embeddable SwiftUI Files picker and a bounded, local SHA-256 exact-match scanner. It makes no network requests, stores no files and needs no special entitlements. The selected Files provider may retrieve its own cloud item. No background/on-access scan, archive extraction, malware heuristics or iPhone-wide protection.

In an iOS 16+ Xcode app, add this local package and present `ShieldFileScanView(scanner: FileScanner(signatures: catalog))`. Catalogues map lowercase SHA-256 digests to detection labels and must be trusted by the caller. No production catalogue, update pipeline or benign fixture is shipped in the library. An empty catalogue reports not scanned. A non-match only means the complete file had no exact digest match in the supplied catalogue.

Run `swift test` on macOS. In an iOS host app, also verify file import and access release with the local Files provider, a cloud-backed document, cancellation and an oversized file. Test catalogue entries use harmless content only.
