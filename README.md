# TouchPIN

Menu-bar app: when Safari asks for your YubiKey PIN, a Touch ID prompt appears automatically; after your fingerprint the PIN is filled in for you (plus Return). The menu item *Type PIN* does the same manually.

## Build & run

Requires macOS 27+, a Mac with Touch ID, and Xcode or the Command Line Tools (`xcode-select --install`).

```sh
make install
```

First launch:
1. Store your PIN (twice).
2. macOS asks for **Accessibility** access. Turn on TouchPIN in
   System Settings → Privacy & Security → Accessibility. This is needed to read the focused field and fill in the PIN.

## Use

Safari shows the PIN sheet → **Touch ID prompt appears by itself** → finger → PIN typed → touch the YubiKey.

Auto-detect watches the focused field (4×/s, via Accessibility) and fires only for these two prompts:

1. **Safari's security-key sheet.** A password field in a Safari sheet (not in the web page) whose
   dialog has a text starting with “Enter the PIN to unlock your security key”. The process must be
   Apple-signed Safari (checked by code signature, not just bundle ID).
2. **ssh-askpass.** A password field in a window of Apple-signed `/usr/bin/osascript` whose text starts with
   “Enter PIN for …-SK key” or “Enter PIN and confirm user presence for …-SK key” (OpenSSH FIDO keys).
   osascript must be running a script named `ssh-askpass` and must have been started by
   `ssh`, `ssh-add`, `ssh-agent`, `ssh-keygen` or `ssh-sk-helper` installed in `/usr/bin` or `/usr/libexec`,
   Homebrew (`/opt/homebrew` or `/usr/local`, including its `Cellar/openssh`) or MacPorts (`/opt/local`).
   A program with one of those names anywhere else is not accepted.

In both cases the dialog must contain exactly one text field. The texts are matched in English.
Each field fires once; if you cancel Touch ID, use *Type PIN* to try again.
If the same ssh command (or Safari) asks for the PIN again within 60 s of a fill (usually because the
stored PIN was rejected), TouchPIN asks before filling it again, since every wrong try counts toward
the key's PIN lockout.

### Program fingerprints

For each recognized prompt TouchPIN takes a fingerprint of every program involved:

- Safari rule: the Safari process.
- ssh rule: the osascript process, the OpenSSH program that asked (`ssh`, `ssh-add`, …) and the
  `ssh-askpass` script file.

A signed program is identified by the cdhash of its **running** code (and the running code must still
match its file); an unsigned program and the script by the SHA-256 of the file. After Touch ID, these are
compared with the programs you approved before. If one is new, or its fingerprint changed, TouchPIN shows
its path with the old and new fingerprint (and version) and fills only if you choose *Trust and Fill*.
Right before filling it checks once more that nothing changed while the alert was open.

The approved list is stored inside `pin.json`, encrypted and authenticated with a key that only exists
after Touch ID, so no other program can add itself to it. Expect one question after a macOS, Safari or
Homebrew openssh update, and after editing the ssh-askpass script. *Change PIN…* starts a new, empty list.
A damaged or tampered list is treated as empty (everything is asked again), never as trusted.

The PIN is only ever put into that one field: after Touch ID it waits for focus to return to it,
and stops (with a beep) as soon as focus moves elsewhere.

If auto-detect doesn't fire: menu → *Inspect Focused Field in 3 s*, click into the PIN field,
and look at the report (also copied to the clipboard). It shows only the field: app, role, whether
it is a secure field outside a web page, the matched prompt sentence, and which rule passes.

*Copy PIN* asks for Touch ID, then puts the PIN on the clipboard for 30 seconds. It is marked as
concealed/transient so clipboard managers that honor those markers don't record it, and it is cleared
after 30 s unless you copied something else in the meantime. Anything that can read the clipboard can
read it during that time.

The menu-bar icon shows state: the key head turns solid while a Touch ID request is in progress, and the
icon is dimmed when auto-detect is off or no PIN is stored.

The menu is a single fixed list; items are greyed out, never hidden, when they don't apply:

- a status line (Ready / Waiting for Touch ID… / No PIN stored / Auto-detect off). Without Accessibility
  permission it becomes *Grant Accessibility Permission…*, which opens System Settings.
- *Type PIN*, *Copy PIN*, *Auto-detect*
- *Set/Change PIN…*, *Remove PIN…* (asks first), *Press Return after PIN*, *Launch at Login*,
  *Inspect Focused Field in 3 s*
- *Quit*

*Type PIN* works on the field that has focus in the frontmost app. There is no global hotkey.

- If it is one of the two prompts auto-detect recognizes, the PIN is filled exactly as auto-detect does
  (plus Return, if *Press Return after PIN* is on).
- Any other field: it asks you to confirm first, then types the PIN as keystrokes, one character at a
  time, and **never presses Return** (even if *Press Return after PIN* is on). Typing stops as soon as
  focus leaves the field.

For recognized prompts the PIN is filled only by setting the field's value through Accessibility, so it
never goes through the system-wide keyboard event stream. If such a field doesn't accept that, nothing is
filled and an alert says so. (Only the optional Return is sent as a keystroke.) Keystrokes are used only
for fields you confirmed by hand.

## How the PIN is protected

- A P-256 key is generated **inside the Secure Enclave** with access control `biometryCurrentSet`.
  It can only be used after a successful Touch ID check, and adding/removing a fingerprint destroys it
  (then you just set the PIN again).
- The PIN is encrypted with ECDH → HKDF-SHA256 → AES-GCM against that key and stored in
  `~/Library/Application Support/TouchPIN/pin.json` (mode 600, folder 700, written atomically;
  a symlinked or foreign-owned file is refused). That file is useless on another Mac or without your fingerprint.
- The decrypted PIN is held as bytes and wiped from memory right after it is filled in.
- The app is signed with the hardened runtime, so other processes can't attach a debugger or
  inject code to read the PIN.
- No passwords fallback: if Touch ID fails/cancels, nothing is typed.

Your YubiKey still needs a physical touch, so the login stays two-factor (key + fingerprint).

## Notes

- Ad-hoc signed builds change identity on every rebuild, so macOS forgets the Accessibility permission.
  Remove and re-add TouchPIN in that list, or build with `make install SIGN_ID=...` (see the `Makefile`).
- Uninstall: quit, delete `/Applications/TouchPIN.app` and `~/Library/Application Support/TouchPIN`.
