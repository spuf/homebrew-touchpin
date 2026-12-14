# TouchPIN

Menu-bar app: when Safari asks for your YubiKey PIN, a Touch ID prompt appears automatically; after your fingerprint the PIN is typed for you (plus Return). **⌃⌥P** does the same manually.

## Build & run

Requires macOS 13+, a Mac with Touch ID, and Xcode or the Command Line Tools (`xcode-select --install`).

```sh
./build.sh install
```

First launch:
1. Store your PIN (twice).
2. macOS asks for **Accessibility** access. Turn on TouchPIN in
   System Settings → Privacy & Security → Accessibility. This is needed to type keystrokes.

Or in Xcode: `open TouchPIN.xcodeproj`, then Run (⌘R). Signing is "Sign to Run Locally"; pick your team in Signing & Capabilities to keep the Accessibility permission across rebuilds.

## Use

Safari shows the PIN sheet → **Touch ID prompt appears by itself** → finger → PIN typed → touch the YubiKey.

Auto-detect watches the focused field (4×/s, via Accessibility) and fires only for these two prompts:

1. **Safari's security-key sheet.** A password field in a Safari sheet (not in the web page) whose
   dialog says “Enter the PIN to unlock your security key”.
2. **ssh-askpass.** A password field in an `/usr/bin/osascript` window whose text starts with
   “Enter PIN for …-SK key” or “Enter PIN and confirm user presence for …-SK key” (OpenSSH FIDO keys).

The texts are matched in English. Each field fires once; if you cancel Touch ID, use **⌃⌥P** to try
again (⌃⌥P types into whatever is focused). After Touch ID it types only if focus is back on that same field.

If auto-detect doesn't fire: menu → *Inspect Focused Field in 3 s*, click into the PIN field,
and look at the report (also copied to the clipboard). It shows only the field: app, role, whether
it is a secure field outside a web page, the matched prompt sentence, and which rule passes.

The menu-bar icon also has *Type PIN*, *Auto-detect PIN Prompt*, *Change/Remove PIN*,
*Press Return after PIN*, *Launch at Login*.

## How the PIN is protected

- A P-256 key is generated **inside the Secure Enclave** with access control `biometryCurrentSet`.
  It can only be used after a successful Touch ID check, and adding/removing a fingerprint destroys it
  (then you just set the PIN again).
- The PIN is encrypted with ECDH → HKDF-SHA256 → AES-GCM against that key and stored in
  `~/Library/Application Support/TouchPIN/pin.json` (mode 600). That file is useless on another Mac
  or without your fingerprint.
- No passwords fallback: if Touch ID fails/cancels, nothing is typed.

Your YubiKey still needs a physical touch, so the login stays two-factor (key + fingerprint).

## Notes

- Ad-hoc signed builds change identity on every rebuild, so macOS forgets the Accessibility permission.
  Remove and re-add TouchPIN in that list, or build with `SIGN_ID=...` (see `build.sh`).
- The PIN goes to whatever has keyboard focus. Press the hotkey only when the PIN field is focused.
- Uninstall: quit, delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.
