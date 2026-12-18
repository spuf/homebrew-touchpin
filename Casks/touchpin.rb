cask "touchpin" do
  version "1.0.2"
  sha256 "bbc16666e95400d8d6200d7f98298916f6236ceb0eeffe8ffbc366364571d56e"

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
    Grant Accessibility access on first launch (System Settings > Privacy & Security >
    Accessibility). Releases share one signing certificate, so the grant survives upgrades.
  EOS
end
