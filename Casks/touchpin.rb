cask "touchpin" do
  version "1.1.1"
  sha256 "dddec65ed6dd642f8f3e4b026f7a4ab1f9e763e2a0cc221c21c578dd5cc235d7"

  url "https://github.com/spuf/homebrew-touchpin/releases/download/v#{version}/TouchPIN-#{version}.zip"
  name "TouchPIN"
  desc "Menu-bar app that fills your YubiKey PIN after Touch ID"
  homepage "https://github.com/spuf/homebrew-touchpin"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: :tahoe

  app "TouchPIN.app"

  # Self-signed (no Developer ID): without this, Gatekeeper blocks every new version.
  postflight_steps do
    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", "{{appdir}}/TouchPIN.app"]
  end

  uninstall quit: "local.touchpin"

  zap trash: "~/Library/Application Support/TouchPIN"

  caveats <<~EOS
    Grant access on first launch in System Settings > Privacy & Security >
    System & App Protection Override (macOS 27.3+; "Accessibility" on earlier versions).
    Releases share one signing certificate, so the grant survives upgrades.
  EOS
end
