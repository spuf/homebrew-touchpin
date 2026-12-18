# TouchPIN

Menu-bar app that fills your YubiKey PIN after Touch ID when a program you made a rule for asks for it, such as Safari's security-key sheet or `ssh-askpass` (OpenSSH FIDO keys).

## Install

Requires macOS 27+ on Apple Silicon with Touch ID.

```sh
brew install --cask spuf/touchpin/touchpin
```

TouchPIN is ad-hoc signed (no Apple Developer ID), so the cask removes the quarantine flag that would otherwise make Gatekeeper block it. Each version has a new signature, so after every install or upgrade grant **Accessibility** access again.

On first launch, store your PIN and grant **Accessibility** access (System Settings → Privacy & Security → Accessibility). Then add a rule for each prompt; there are none by default.

### From source

Requires Xcode 27+.

```sh
make install
```

Pass `SIGN_ID="Apple Development: …"` to keep the Accessibility permission across rebuilds.

## Use

- **Rules → Add Rule from Focused Field in 3 s…**: choose it, then click into the PIN field of a real prompt. Click a rule in the menu to edit or delete it.
- **Auto-detect**: prompt matches a rule → Touch ID → PIN typed as keystrokes (+ optional Return) → touch the key. The field must be empty.
- **Type PIN**: types into the focused field; unrecognized fields need confirmation and never get Return.
- **Copy PIN**: clipboard for 30 s, marked concealed/transient.
- A repeat prompt within 60 s of a fill asks first, to avoid PIN lockout.
- Fingerprints of the involved programs (cdhash or SHA-256) are checked against an approved list; new or changed ones need *Trust and Fill*.

## Rules

A rule matches a prompt by:

- **Programs** (fixed): the program that owns the field, the script it runs (for interpreters such as `osascript`) and its direct parent unless that is `launchd`. `ssh`, `ssh-add` and `ssh-agent` therefore need a rule each. Homebrew version folders are ignored.
- **Dialog text** (editable): text the dialog must contain, or a regular expression. Case and line breaks don't matter. For ssh, remove the key path to cover all keys.

The field must also be a password field outside any web page and the only text field in its window. Rules are stored in `~/Library/Application Support/TouchPIN/rules.json`.

## Security

- A new or changed rule fills nothing until you approve it after Touch ID, even if `rules.json` was edited by another program. Changing the PIN resets approvals.

- PIN encrypted (ECDH → HKDF-SHA256 → AES-GCM) with a Secure Enclave key gated by `biometryCurrentSet`, stored in `~/Library/Application Support/TouchPIN/pin.json` (mode 600).
- The list of approved programs and rules is encrypted in the same file; tampering resets it.
- Hardened runtime, PIN wiped from memory after use, no password fallback.
- The YubiKey still needs a physical touch.

## Uninstall

```sh
brew uninstall --zap --cask touchpin
```

This also deletes `~/Library/Application Support/TouchPIN`. Without Homebrew: quit, then delete `/Applications/TouchPIN.app` and that folder.

## Releasing

Push a tag: `git tag v1.2.3 && git push origin v1.2.3`. The [release workflow](.github/workflows/release.yml) tests and builds the app, attaches `TouchPIN-1.2.3.zip` to a GitHub release and commits the new `version` and `sha256` to `Casks/touchpin.rb` on `main`.
