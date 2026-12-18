# TouchPIN

Menu-bar app that types your YubiKey PIN after Touch ID, for prompts you add rules for (e.g. Safari's security-key sheet, `ssh-askpass`).

## Install

macOS 26+, Apple Silicon, Touch ID.

```sh
brew install --cask spuf/touchpin/touchpin
```

On first launch, store your PIN, grant **Accessibility** (System Settings → Privacy & Security), and add rules (none by default).

TouchPIN is ad-hoc signed, so the cask clears the quarantine flag, and every install or upgrade needs Accessibility granted again.

### From source

Xcode 27.2+. Open `TouchPIN.xcodeproj` and run, or:

```sh
xcodebuild -scheme TouchPIN -configuration Release -derivedDataPath build/DerivedData build
pkill -x TouchPIN; rm -rf /Applications/TouchPIN.app
cp -R build/DerivedData/Build/Products/Release/TouchPIN.app /Applications/ && open /Applications/TouchPIN.app
```

To keep Accessibility across rebuilds, add `CODE_SIGN_IDENTITY="Apple Development: …" DEVELOPMENT_TEAM=<team id>`.

Code and tests are in the `TouchPINKit` package (`Sources/`, `Tests/`); `App/` holds the entry point and icons.

```sh
swift test
swift format lint --strict --recursive --parallel Package.swift App Sources Tests
```

## Use

- **Rules → Add Rule from Focused Field in 3 s…**, then click into a real prompt's PIN field. Click a rule to edit or delete it.
- **Auto-detect**: matching prompt → Touch ID → PIN typed (+ optional Return) → touch the key. The field must be empty.
- **Type PIN**: types into the focused field; unknown fields ask first and never get Return.
- **Copy PIN**: clipboard for 30 s, marked concealed.
- A second prompt within 60 s asks first, to avoid PIN lockout.
- New or changed program fingerprints need *Trust and Fill*.

## Rules

A rule matches on:

- **Programs** (fixed): the field's owner, the script it runs (for interpreters like `osascript`), and its parent unless `launchd`. So `ssh`, `ssh-add` and `ssh-agent` each need a rule. Homebrew version folders are ignored.
- **Dialog text** (editable): text or a regex, ignoring case and line breaks. For ssh, drop the key path to match all keys.

The field must be a password field, outside web pages, and the only text field in its window. Rules live in `~/Library/Application Support/TouchPIN/rules.json`.

## Security

- New or changed rules fill nothing until approved with Touch ID, even if edited outside the app. Changing the PIN resets approvals.
- The PIN is encrypted with a Secure Enclave key gated by `biometryCurrentSet` (ECDH → HKDF-SHA256 → AES-GCM) in `pin.json` (mode 600), next to `rules.json`.
- Approvals are encrypted in the same file; tampering resets them.
- Hardened runtime, PIN wiped after use, no password fallback.
- The YubiKey still needs a touch.

## Uninstall

```sh
brew uninstall --zap --cask touchpin
```

Without Homebrew: quit, then delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.

## Releasing

[CI](.github/workflows/ci.yml) tests every push and PR. To release, run **Actions → Release** on `main` with `patch`, `minor` or `major`; the tag is created only if tests and build pass. Pushing a `v1.2.3` tag also works. The [workflow](.github/workflows/release.yml) publishes `TouchPIN-1.2.3.zip` and updates `Casks/touchpin.rb` on `main`.
