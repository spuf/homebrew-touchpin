cask "touchpin" do
  version "1.3.0"
  sha256 "77f06f76b33cd8d66002769bbda0979760dcf32a3e29c13dd43e4c57deb8485f"

  url "https://github.com/spuf/homebrew-touchpin/releases/download/v#{version}/TouchPIN-#{version}.zip"
  name "TouchPIN"
  desc "Menu-bar app that types your PIN after Touch ID"
  homepage "https://github.com/spuf/homebrew-touchpin"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: :tahoe

  app "TouchPIN.app"

  # Self-signed: Gatekeeper would block every new version.
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/TouchPIN.app"]
  end

  uninstall quit: "local.touchpin"

  zap trash: "~/Library/Application Support/TouchPIN"

  caveats <<~EOS
    On first launch, grant access in System Settings > Privacy & Security >
    System & App Protection Override ("Accessibility" before macOS 27.3).
    If macOS asks which apps to control, choose Override System Protections.
  EOS
end
