// swift-tools-version: 6.2
import PackageDescription

// The validation checkout lives at <product>/validation.
let package = Package(
    name: "IdentityProof",
    platforms: [.macOS(.v26)],
    dependencies: [.package(path: "../../../../apps/shared/OpenClawKit")],
    targets: [
        .executableTarget(
            name: "IdentityProof",
            dependencies: [.product(name: "OpenClawKit", package: "OpenClawKit")],
            path: "Sources"),
        .testTarget(
            name: "OpenClawKitTests",
            dependencies: [.product(name: "OpenClawKit", package: "OpenClawKit")],
            path: "Tests",
            swiftSettings: [
                .enableUpcomingFeature("StrictConcurrency"),
                .enableExperimentalFeature("SwiftTesting"),
            ]),
    ])
