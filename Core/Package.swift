// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ProtonPasskeysCore",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ProtonPasskeysCore", targets: ["ProtonPasskeysCore"]),
    ],
    targets: [
        .target(name: "ProtonPasskeysCore"),
        // 開発用ドライラン（Keychain には書かない）
        .executableTarget(name: "ppk-check", dependencies: ["ProtonPasskeysCore"]),
        .testTarget(
            name: "ProtonPasskeysCoreTests",
            dependencies: ["ProtonPasskeysCore"],
            resources: [.copy("Fixtures")]
        ),
    ]
)
