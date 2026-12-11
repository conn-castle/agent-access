// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentAccessProtocol",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(
            name: "AgentAccessProtocol",
            targets: ["AgentAccessProtocol"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.28.0"),
    ],
    targets: [
        .target(
            name: "AgentAccessProtocol",
            dependencies: [
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ],
            path: ".",
            exclude: [
                "agentaccess.proto",
                "gen/go",
                "swift/Tests",
                "validate.go",
                "validate_test.go",
                "wire.go",
            ],
            sources: ["gen/swift", "swift/Sources"]
        ),
        .testTarget(
            name: "AgentAccessProtocolTests",
            dependencies: ["AgentAccessProtocol"],
            path: "swift/Tests/AgentAccessProtocolTests"
        ),
    ]
)
