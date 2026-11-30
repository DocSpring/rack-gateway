// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0

import PackageDescription

let package = Package(
    name: "DeviceKey",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "DeviceKey", targets: ["DeviceKey"]),
    ],
    targets: [
        .target(name: "DeviceKey"),
        .testTarget(name: "DeviceKeyTests", dependencies: ["DeviceKey"]),
    ]
)
