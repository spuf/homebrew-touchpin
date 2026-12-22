# TouchPIN

Menu-bar app that types your YubiKey PIN after Touch ID, for prompts you add rules for (e.g. Safari's security-key sheet, `ssh-askpass`).

## Install

macOS 26+, Apple Silicon, Touch ID.

```sh
brew install --cask spuf/touchpin/touchpin
```

On first launch, store your PIN, grant access in System Settings → Privacy & Security → **System & App Protection Override** (called **Accessibility** before macOS 27.3), and add rules (none by default).

TouchPIN is signed with its own self-signed certificate rather than an Apple Developer ID, so the cask clears the quarantine flag. Every release uses the same certificate, so Accessibility stays granted across upgrades.

### Verifying a release

Each release zip has a signed [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) tying it to the commit and workflow run that built it:

```sh
gh attestation verify TouchPIN-1.2.3.zip --repo spuf/homebrew-touchpin
```

The app should be signed with the release certificate (ECDSA P-384), whose SHA-256 fingerprint is `B40287C719C448F78E46EDEF9A24801EDDD30FAA2CEDF230F56D8ED75321C329`:

```sh
cd "$(mktemp -d)" && codesign -d --extract-certificates /Applications/TouchPIN.app && shasum -a 256 codesign0
```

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

- No dependencies and no network code: only Apple's frameworks.
- The PIN is encrypted with [HPKE](https://www.rfc-editor.org/rfc/rfc9180) (P-256, AES-256-GCM) from Apple's CryptoKit, with a post-quantum ML-KEM-1024 secret as its pre-shared key. Both private keys stay in the Secure Enclave and need Touch ID, with no password fallback.
- It is stored in `pin.json` (mode 600). A keychain item detects older copies being restored. After upgrading from 1.1 or earlier, set the PIN again.
- New or changed rules and programs fill nothing until approved with Touch ID. Changing the PIN resets approvals; deleting a rule revokes its approval.
- Programs are recognized by their code signature hash, unsigned programs and scripts by the SHA-256 of their file. Those changed after the program started aren't filled.
- Programs started with variables that load other code (`DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, …) aren't filled. macOS hides these for its own programs (`/bin/zsh`, `osascript`, `/usr/bin/ssh`), so shell startup variables can't be checked there.
- The YubiKey still needs a touch.

Not covered: what an approved program reads (`~/.zshenv`, `~/.ssh/config`), `PATH`, or the folders above a script. Keep approved scripts where only an administrator can change them.

## Uninstall

```sh
brew uninstall --zap --cask touchpin
```

Without Homebrew: quit, then delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.

## Releasing

Run **Actions → Release** on `main` with `patch`, `minor` or `major`, or push a `v1.2.3` tag. The [workflow](.github/workflows/release.yml) tests, builds, signs and publishes the app, then updates the cask.

Signing needs the repository secret `SIGNING_IDENTITY_PEM_BASE64`. To create or rotate it, run `scripts/generate-signing-cert.sh`, set the secret, back it up offline and commit. Users then grant access once more.
