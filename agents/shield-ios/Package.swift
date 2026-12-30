// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ShieldFileScan",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "ShieldFileScan", targets: ["ShieldFileScan"])],
    targets: [
        .target(name: "ShieldFileScan"),
        .testTarget(name: "ShieldFileScanTests", dependencies: ["ShieldFileScan"])
    ]
)
