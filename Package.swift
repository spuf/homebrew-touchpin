// swift-tools-version:6.4
import PackageDescription

// The app's code and tests. TouchPIN.xcodeproj wraps TouchPINKit in the app bundle.
let package = Package(
  name: "TouchPINKit",
  platforms: [.macOS(.v26)],
  products: [
    .library(name: "TouchPINKit", targets: ["TouchPINKit"])
  ],
  targets: [
    .target(name: "TouchPINKit", path: "Sources/TouchPINKit"),
    .testTarget(name: "TouchPINTests", dependencies: ["TouchPINKit"], path: "Tests/TouchPINTests"),
  ]
)
