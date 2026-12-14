// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentAccessCore",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(
            name: "AgentAccessE2EE",
            targets: ["AgentAccessE2EE"]
        ),
        .library(
            name: "AgentAccessKit",
            targets: ["AgentAccessKit"]
        ),
    ],
    dependencies: [
        .package(path: "../../../protocol"),
    ],
    targets: [
        .target(
            name: "AgentAccessE2EE",
            dependencies: [
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
        .executableTarget(
            name: "AgentAccessInteropHarness",
            dependencies: [
                "AgentAccessE2EE",
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
        .target(
            name: "AgentAccessKit",
            dependencies: [
                "AgentAccessE2EE",
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
        .testTarget(
            name: "AgentAccessE2EETests",
            dependencies: [
                "AgentAccessE2EE",
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
        .testTarget(
            name: "AgentAccessKitTests",
            dependencies: [
                "AgentAccessKit",
                "AgentAccessE2EE",
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
        .testTarget(
            name: "AgentAccessCrossStackTests",
            dependencies: [
                "AgentAccessKit",
                "AgentAccessE2EE",
                .product(name: "AgentAccessProtocol", package: "protocol"),
            ]
        ),
    ]
)
