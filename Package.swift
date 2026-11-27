// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "ComposeSecretClaimKit",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9)
    ],
    products: [
        .library(name: "ComposeSecretClaimKit", targets: ["ComposeSecretClaimKit"]),
        .executable(name: "ComposeSecretClaimDemo", targets: ["ComposeSecretClaimDemo"])
    ],
    targets: [
        .target(name: "ComposeSecretClaimKit"),
        .executableTarget(name: "ComposeSecretClaimDemo", dependencies: ["ComposeSecretClaimKit"]),
        .testTarget(name: "ComposeSecretClaimKitTests", dependencies: ["ComposeSecretClaimKit"])
    ],
    swiftLanguageModes: [.v6]
)
