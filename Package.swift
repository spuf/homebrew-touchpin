// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "TouchPIN",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "TouchPIN", path: "Sources/TouchPIN")
    ]
)
