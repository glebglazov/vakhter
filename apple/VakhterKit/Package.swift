// swift-tools-version: 6.0
import PackageDescription

// No dependencies: a person approves with this code, so it holds no code of
// other people.
let package = Package(
    name: "VakhterKit",
    platforms: [.iOS(.v18), .macOS(.v15)],
    products: [.library(name: "VakhterKit", targets: ["VakhterKit"])],
    targets: [
        .target(name: "VakhterKit"),
        .testTarget(name: "VakhterKitTests", dependencies: ["VakhterKit"]),
    ]
)
