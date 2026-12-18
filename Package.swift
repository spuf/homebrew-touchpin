// swift-tools-version:6.4
import PackageDescription

let package = Package(
  name: "TouchPIN",
  platforms: [.macOS(.v27)],
  targets: [
    .executableTarget(name: "TouchPIN", path: "Sources/TouchPIN"),
    .testTarget(name: "TouchPINTests", dependencies: ["TouchPIN"], path: "Tests/TouchPINTests"),
  ]
)
