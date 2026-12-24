# TouchPIN

A menu-bar app that types your PIN after Touch ID. It fills only prompts you add rules for, such as Safari's security-key sheet or `ssh-askpass`.

## Install

You need macOS 26+, Apple Silicon and Touch ID.

```sh
brew install --cask spuf/touchpin/touchpin
```

On first launch, set your PIN and allow access in System Settings → Privacy & Security → **System & App Protection Override** (**Accessibility** before macOS 27.3). If macOS asks which apps to control, choose **Override System Protections**. With **Choose Apps**, TouchPIN can't see prompts from other apps.

TouchPIN is self-signed (no Apple Developer ID), so the cask clears the quarantine flag.

To remove it, run `brew uninstall --zap --cask touchpin`.

## Use

- **Rules → Add Rule from Focused Field in 3 s…**, then click into the PIN field. Click a rule to edit or delete it.
- **Auto-detect**: when a prompt matches a rule, use Touch ID and the PIN is typed. The field must be empty.
- **Type PIN**: types into the focused field, also in terminals. Asks first if no rule matches, and then never presses Return.
- **Copy PIN**: clears the clipboard after 30 s.
- After 3 fills in 30 s, TouchPIN asks first: too many wrong PINs lock the key.

## Rules

A rule matches a password field that is the only text field in its window and not in a web page. It checks:

- **Programs** (fixed): the app, the script it runs (for example with `osascript`) and the program that started it. So `ssh`, `ssh-add` and `ssh-agent` each need a rule. Homebrew versions don't matter.
- **Dialog text** (editable): a regex that ignores case and line breaks. For ssh, remove the key path to match all keys.

Rules are in `~/Library/Application Support/TouchPIN/rules.json`.

## Security

- No dependencies and no network code.
- The PIN is encrypted in `pin.json` with [HPKE](https://www.rfc-editor.org/rfc/rfc9180) (P-256, AES-256-GCM) and post-quantum ML-KEM-1024. Padding hides its length.
- The keys are in a keychain item only TouchPIN can read. They work only in this Mac's Secure Enclave after Touch ID, with no password fallback.
- You approve every new or changed rule and program before it gets the PIN. A hash in the keychain protects this list. A new PIN clears it.
- Programs are checked by code signature, scripts and unsigned programs by SHA-256. Nothing is filled if one of these files changed after it was started.
- Programs started with variables that load other code (`DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, …) are refused. macOS hides the variables of its own programs (`/bin/zsh`, `/usr/bin/ssh`), so those can't be checked.
- Changing or removing the PIN erases the keys. An empty keychain item named TouchPIN may stay if an earlier version made it.

Not checked: files an approved program reads (`~/.zshenv`, `~/.ssh/config`), `PATH`, and the folders above a script. Keep approved scripts where only an administrator can change them.

## Verify a release

```sh
gh attestation verify TouchPIN-1.2.3.zip --repo spuf/homebrew-touchpin
cd "$(mktemp -d)" && codesign -d --extract-certificates /Applications/TouchPIN.app && shasum -a 256 codesign0
```

The certificate's SHA-256 must be `B40287C719C448F78E46EDEF9A24801EDDD30FAA2CEDF230F56D8ED75321C329`.

## Develop

Open `TouchPIN.xcodeproj` in Xcode 27.3+, or:

```sh
swift test
swift format lint --strict --recursive --parallel Package.swift App Sources Tests
xcodebuild -scheme TouchPIN -configuration Release -derivedDataPath build/DerivedData build
```

The app is in `build/DerivedData/Build/Products/Release`. To keep access after a rebuild, add `CODE_SIGN_IDENTITY="Apple Development: …" DEVELOPMENT_TEAM=<team id>`.

To release, run **Actions → Release** on `main` or push a `v1.2.3` tag. To change the signing certificate, run `scripts/generate-signing-cert.sh` and follow its output. Users must then allow access again.
