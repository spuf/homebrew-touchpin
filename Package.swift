// swift-tools-version:6.4
import PackageDescription

let package = Package(
  name: "TouchPINKit",
  platforms: [.macOS(.v26)],
  products: [.library(name: "TouchPINKit", targets: ["TouchPINKit"])],
  targets: [
    .target(name: "TouchPINKit"),
    .testTarget(name: "TouchPINTests", dependencies: ["TouchPINKit"]),
  ]
)
