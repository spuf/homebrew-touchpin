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

Code signing itself can't be post-quantum yet: Apple's code signatures and GitHub's attestations (Sigstore, ECDSA P-256) are classical. To rotate the certificate, run `scripts/generate-signing-cert.sh` and keep an offline backup of `SIGNING_IDENTITY_PEM_BASE64`; every user then grants Accessibility once more.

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

- New or changed rules fill nothing until approved with Touch ID, even if edited outside the app. Changing the PIN resets approvals; deleting a rule revokes its approval.
- The PIN is encrypted under two Secure Enclave keys gated by `biometryCurrentSet`, so it stays safe unless both are broken: P-256 ECDH and post-quantum ML-KEM-1024 → HKDF-SHA384 over both secrets and every public value → AES-256-GCM, with the key material authenticated as well. It is stored in `pin.json` (mode 600), next to `rules.json`.
- Approvals are encrypted in the same file and bound to the sealed PIN; tampering resets them. A keychain item records which `pin.json` and which copy of the approvals are current, so restoring an older copy resets approvals, or asks you to set the PIN again.
- Pins stored by 1.0.x use an older format: set the PIN again after upgrading.
- Signed programs are recognized by their cdhash (SHA-256 cut to 160 bits, the kernel's code identity); unsigned programs and scripts by the SHA-256 of their file.
- Programs started with variables that load other code (`DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, `BASH_ENV`, `SSH_SK_PROVIDER`, …) aren't filled. macOS hides the environment of its own programs (`/bin/zsh`, `osascript`, `/usr/bin/ssh`); those ignore `DYLD_*`, but shell startup variables can't be checked for them.
- Scripts, unsigned programs and links to them that changed after the program started aren't filled: it may have run another version.
- Hardened runtime, PIN wiped after use, no password fallback.
- The YubiKey still needs a touch.

Fingerprints can't see everything an approved program reads: its config (`~/.zshenv`, `~/.ssh/config`), `PATH`, or the folders above a script. Keep approved scripts where only an administrator can change them.

## Uninstall

```sh
brew uninstall --zap --cask touchpin
```

Without Homebrew: quit, then delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.

## Releasing

[CI](.github/workflows/ci.yml) tests every push and PR. To release, run **Actions → Release** on `main` with `patch`, `minor` or `major`; the tag is created only if tests and build pass. Pushing a `v1.2.3` tag also works. The [workflow](.github/workflows/release.yml) signs the app, publishes `TouchPIN-1.2.3.zip` with a provenance attestation and updates `Casks/touchpin.rb` on `main`. Signing needs the repository secrets `SIGNING_P12_BASE64` (the base64 `.p12` of the release certificate) and `SIGNING_P12_PASSWORD`; the workflow checks the certificate's SHA-256 fingerprint and refuses any other.

To create or rotate the certificate, run `scripts/generate-signing-cert.sh`. It writes the `.p12` and both secret values to a temporary directory and updates the fingerprint in the workflow and this README. Set the secrets, back up the `.p12` and its password, then commit. After a rotation, users grant Accessibility once more.
