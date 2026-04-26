// swift-tools-version: 5.10
//
// JiuHua — Latch's network-diagnostic + remote-shell library, extracted
// from the iOS app so that:
//   1. unit tests can run outside the Xcode app target
//   2. macOS tools / future platforms can link it
//   3. the iOS side stays a thin shell over this package
//
// No non-Foundation / non-Darwin / non-Network deps on purpose —
// this is meant to be a drop-in for anything that wants ICMP,
// traceroute, TLS inspection, or a chat-first diagnostic shell.

import PackageDescription

let package = Package(
    name: "JiuHua",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
        .tvOS(.v17),
    ],
    products: [
        .library(
            name: "JiuHua",
            targets: ["JiuHua"]
        ),
    ],
    targets: [
        .target(
            name: "JiuHua"
        ),
        .testTarget(
            name: "JiuHuaTests",
            dependencies: ["JiuHua"]
        ),
    ]
)
