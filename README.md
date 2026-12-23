# TouchPIN

Menu-bar app that types your PIN after Touch ID, for prompts you add rules for (e.g. Safari's security-key sheet, `ssh-askpass`).

## Install

macOS 26+, Apple Silicon, Touch ID.

```sh
brew install --cask spuf/touchpin/touchpin
```

On first launch, store your PIN, grant access in System Settings → Privacy & Security → **System & App Protection Override** (**Accessibility** before macOS 27.3), and add rules.

macOS 27.3 then asks which apps TouchPIN may control. Choose **Override System Protections**: prompts can come from any program. With **Choose Apps**, TouchPIN can't see prompts from apps you didn't choose.

TouchPIN is self-signed (no Apple Developer ID), so the cask clears the quarantine flag.

### Verifying a release

Each zip has a [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations):

```sh
gh attestation verify TouchPIN-1.2.3.zip --repo spuf/homebrew-touchpin
```

The signing certificate's SHA-256 fingerprint is `B40287C719C448F78E46EDEF9A24801EDDD30FAA2CEDF230F56D8ED75321C329`:

```sh
cd "$(mktemp -d)" && codesign -d --extract-certificates /Applications/TouchPIN.app && shasum -a 256 codesign0
```

### From source

Xcode 27.3+. Open `TouchPIN.xcodeproj` and run, or:

```sh
xcodebuild -scheme TouchPIN -configuration Release -derivedDataPath build/DerivedData build
pkill -x TouchPIN; rm -rf /Applications/TouchPIN.app
cp -R build/DerivedData/Build/Products/Release/TouchPIN.app /Applications/ && open /Applications/TouchPIN.app
```

To keep access across rebuilds, add `CODE_SIGN_IDENTITY="Apple Development: …" DEVELOPMENT_TEAM=<team id>`.

```sh
swift test
swift format lint --strict --recursive --parallel Package.swift App Sources Tests
```

## Use

- **Rules → Add Rule from Focused Field in 3 s…**, then click into a prompt's PIN field. Click a rule to edit or delete it.
- **Auto-detect**: matching prompt → Touch ID → PIN typed (+ optional Return) → touch the key. The field must be empty.
- **Type PIN**: types into the focused field; unknown fields ask first and never get Return. Also works in terminals (`ssh`, `ykman`).
- **Copy PIN**: clipboard for 30 s, marked concealed.
- After 3 fills within 30 s, TouchPIN asks first, to avoid PIN lockout.

## Rules

- **Programs** (fixed): the field's owner, the script it runs (for interpreters like `osascript`), and its parent unless `launchd`. So `ssh`, `ssh-add` and `ssh-agent` each need a rule. Homebrew version folders are ignored.
- **Dialog text** (editable): a regex, ignoring case and line breaks. Text taken from a field is escaped (`.` → `\.`). For ssh, drop the key path to match all keys.

The field must be a password field, outside web pages, and the only text field in its window. Rules live in `~/Library/Application Support/TouchPIN/rules.json`.

## Security

- No dependencies, no network code.
- The PIN is padded to hide its length and encrypted with [HPKE](https://www.rfc-editor.org/rfc/rfc9180) (P-256, AES-256-GCM) and a pre-shared key from post-quantum ML-KEM-1024. The result is in `pin.json` (mode 600).
- Both private keys are in a keychain item only TouchPIN can read. They work only in this Mac's Secure Enclave, after Touch ID, with no password fallback.
- `pin.json` also lists approved rules and programs. A hash in the keychain item detects older or edited approvals.
- Changing or removing the PIN erases the keys. If an earlier version of the app created the item, macOS leaves an empty one named TouchPIN.
- New or changed rules and programs fill nothing until you approve them with Touch ID and *Trust and Fill*. Changing the PIN resets approvals; deleting a rule revokes its approval.
- Programs are recognized by code signature hash, unsigned programs and scripts by file SHA-256. Files changed after the program started aren't filled.
- Programs started with variables that load other code (`DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, …) aren't filled. macOS hides these for its own programs (`/bin/zsh`, `osascript`, `/usr/bin/ssh`), so shell startup variables can't be checked there.
- The security key still needs a touch.

Not covered: what an approved program reads (`~/.zshenv`, `~/.ssh/config`), `PATH`, or the folders above a script. Keep approved scripts where only an administrator can change them.

## Uninstall

```sh
brew uninstall --zap --cask touchpin
```

Without Homebrew: quit, then delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.

## Releasing

Run **Actions → Release** on `main` with `patch`, `minor` or `major`, or push a `v1.2.3` tag. The [workflow](.github/workflows/release.yml) tests, builds, signs and publishes the app, then updates the cask.

Signing needs the repository secret `SIGNING_IDENTITY_PEM_BASE64`. To create or rotate it, run `scripts/generate-signing-cert.sh` and follow its output. Users then grant access once more.
