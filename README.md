# TouchPIN

Menu-bar app that fills your YubiKey PIN after Touch ID when Safari's security-key sheet or `ssh-askpass` (OpenSSH FIDO keys) asks for it.

## Install

Requires macOS 27+, Touch ID and Xcode or the Command Line Tools.

```sh
make install
```

Pass `SIGN_ID="Apple Development: …"` to keep the Accessibility permission across rebuilds. On first launch, store your PIN and grant **Accessibility** access (System Settings → Privacy & Security → Accessibility).

## Use

- **Auto-detect**: recognized prompt → Touch ID → PIN filled (+ optional Return) → touch the key. Only Apple-signed Safari and `osascript` running `ssh-askpass` from a known OpenSSH install are accepted; prompts are matched in English.
- **Type PIN**: fills the focused field; unrecognized fields need confirmation, are typed as keystrokes and never get Return.
- **Copy PIN**: clipboard for 30 s, marked concealed/transient.
- **Inspect Focused Field in 3 s**: shows why auto-detect didn't fire.
- A repeat prompt within 60 s of a fill asks first, to avoid PIN lockout.
- Fingerprints of the involved programs (cdhash or SHA-256) are checked against an approved list; new or changed ones need *Trust and Fill*.

## Security

- PIN encrypted (ECDH → HKDF-SHA256 → AES-GCM) with a Secure Enclave key gated by `biometryCurrentSet`, stored in `~/Library/Application Support/TouchPIN/pin.json` (mode 600).
- The approved-program list is encrypted in the same file; tampering resets it.
- Hardened runtime, PIN wiped from memory after use, no password fallback.
- The YubiKey still needs a physical touch.

## Uninstall

Quit, then delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.
