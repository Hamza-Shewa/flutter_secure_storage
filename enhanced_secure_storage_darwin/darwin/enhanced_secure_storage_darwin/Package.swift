// swift-tools-version: 5.9
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "enhanced_secure_storage_darwin",
    platforms: [
        .iOS("13.0"),
        .macOS("10.14")
    ],
    products: [
        .library(name: "enhanced-secure-storage-darwin", targets: ["enhanced_secure_storage_darwin"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "enhanced_secure_storage_darwin",
            dependencies: [],
            resources: [
                .process("Resources"),
            ]
        )
    ]
)
