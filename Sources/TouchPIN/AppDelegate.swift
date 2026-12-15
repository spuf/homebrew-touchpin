import AppKit
import LocalAuthentication
import ServiceManagement

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let watcher = PromptWatcher()
    /// A Touch ID request is in progress. Auto-detect is paused meanwhile.
    private var busy = false {
        didSet { watcher.isPaused = busy }
    }
    /// Which prompt source (see `PromptWatcher.Match.source`) a PIN was last filled for, and when.
    private var lastFill: (source: pid_t, at: Date)?
    /// The same source asking again this soon after a fill most likely means the PIN was rejected.
    private static let repromptWindow: TimeInterval = 60

    private var pressReturn: Bool {
        get { UserDefaults.standard.object(forKey: "pressReturn") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "pressReturn") }
    }
    private var autoDetect: Bool {
        get { UserDefaults.standard.object(forKey: "autoDetect") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "autoDetect") }
    }

    // MARK: Lifecycle

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.button?.image = NSImage(systemSymbolName: "key.viewfinder",
                                           accessibilityDescription: "TouchPIN")
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu

        watcher.onPrompt = { [weak self] match in self?.autoFill(match) }
        if autoDetect { watcher.start() }

        Typer.isTrusted(prompt: true)
        if !PinVault.isSet {
            DispatchQueue.main.async { self.setPIN() }
        }
    }

    // MARK: Menu (rebuilt each time it opens so state is current)

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let set = PinVault.isSet
        let usable = set && !busy   // greyed out while a Touch ID request is in progress

        let type = NSMenuItem(title: "Type PIN into Focused Field", action: usable ? #selector(typePIN) : nil,
                              keyEquivalent: "")
        type.target = self
        menu.addItem(type)

        let copy = NSMenuItem(title: "Copy PIN", action: usable ? #selector(copyPIN) : nil, keyEquivalent: "")
        copy.target = self
        menu.addItem(copy)

        let auto = item("Auto-detect PIN Prompt", #selector(toggleAutoDetect))
        auto.state = autoDetect ? .on : .off
        menu.addItem(auto)
        menu.addItem(.separator())

        menu.addItem(item(set ? "Change PIN…" : "Set PIN…", #selector(setPIN)))
        if set { menu.addItem(item("Remove PIN", #selector(removePIN))) }
        menu.addItem(.separator())

        let ret = item("Press Return after PIN", #selector(toggleReturn))
        ret.state = pressReturn ? .on : .off
        menu.addItem(ret)

        let login = item("Launch at Login", #selector(toggleLogin))
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        menu.addItem(login)

        menu.addItem(item("Inspect Focused Field in 3 s", #selector(inspectFocused)))

        if !Typer.isTrusted(prompt: false) {
            menu.addItem(.separator())
            menu.addItem(item("⚠︎ Grant Accessibility Permission…", #selector(openAccessibility)))
        }
        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Quit TouchPIN", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
    }

    private func item(_ title: String, _ action: Selector) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: action, keyEquivalent: "")
        i.target = self
        return i
    }

    // MARK: Filling the PIN

    /// How the PIN goes into the field.
    private enum Mode {
        /// Set the field's value via Accessibility (+ optional Return). Only for recognized PIN prompts.
        case fill
        /// Type it as keystrokes, never pressing Return. For any other field, after confirmation.
        case keystrokes
    }

    /// Menu: put the PIN into the field that has focus in the frontmost app.
    /// A field auto-detect recognizes is filled directly; any other field is typed into
    /// as keystrokes (without Return) after the user confirms.
    @objc func typePIN() {
        guard let el = watcher.focusedElement(), let info = PromptWatcher.inspect(el) else {
            showAlert("No field to fill.", "Click into the PIN field first, then choose Type PIN from the menu.")
            return
        }
        let app = AX.app(of: el)
        let reason = "type your security key PIN into \(info.appName)"

        if info.isPinPrompt {
            unlockAndType(reason: reason, target: el, app: app, mode: .fill, source: info.source)
            return
        }

        var why = "The focused field in \(info.appName) is not a recognized security-key PIN prompt."
        if info.inWebContent {
            why += " It is part of a web page."
        } else if !info.isSecure {
            why += " It is not a password field, so the PIN would be visible there."
        }
        guard confirm("Type your PIN into this field?",
                      why + "\n\nThe PIN will be typed as keystrokes (Return is not pressed)."
                          + " Only continue if this really is your security key's PIN prompt.",
                      action: "Type PIN") else { return }
        unlockAndType(reason: reason, target: el, app: app, mode: .keystrokes, source: nil)
    }

    /// How long a copied PIN stays on the clipboard.
    private static let clipboardSeconds: TimeInterval = 30

    /// Menu: Touch ID, then put the PIN on the clipboard. It is marked concealed and transient
    /// (clipboard managers skip it) and cleared after 30 s unless something else was copied since.
    @objc func copyPIN() {
        guard !busy else { return }
        guard PinVault.isSet else { setPIN(); return }
        busy = true
        PinVault.unlock(reason: "copy your security key PIN to the clipboard") { [weak self] result in
            DispatchQueue.main.async {
                self?.busy = false
                guard var pin = try? result.get() else {
                    if case .failure(let error) = result { self?.report(error) }
                    return
                }
                let text = String(decoding: pin, as: UTF8.self)
                PinVault.wipe(&pin)
                let pb = NSPasteboard.general
                pb.prepareForNewContents(with: .currentHostOnly)   // keep it off Universal Clipboard
                pb.setString(text, forType: .string)
                pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
                pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
                let count = pb.changeCount
                DispatchQueue.main.asyncAfter(deadline: .now() + Self.clipboardSeconds) {
                    if pb.changeCount == count { pb.clearContents() }
                }
            }
        }
    }

    /// Auto-detect: Touch ID pops up as soon as a PIN field gets focus.
    private func autoFill(_ match: PromptWatcher.Match) {
        var app: NSRunningApplication?
        if let last = lastFill, last.source == match.source,
           Date().timeIntervalSince(last.at) < Self.repromptWindow {
            // The same ssh command / Safari asks again right after a fill: the stored PIN may be wrong,
            // and every wrong try counts toward the key's PIN lockout. Don't retry it without asking.
            guard confirm("Fill the PIN again?",
                          "\(match.appName) is asking for the PIN again right after TouchPIN filled it."
                              + " If the stored PIN is wrong, each try uses up one of your security key's PIN"
                              + " attempts (after 8 wrong tries the key must be reset).\n\nIf the PIN was"
                              + " rejected, cancel and update it with Change PIN…",
                          action: "Fill Again") else { return }
            app = AX.app(of: match.element)   // focus left the prompt for the alert; give it back
        }
        unlockAndType(reason: "type your security key PIN into \(match.appName)", target: match.element,
                      app: app, mode: .fill, source: match.source)
    }

    /// Touch ID, then puts the PIN into `target` only once it has keyboard focus again.
    /// `app` is re-activated first (focus left it for our confirmation alert).
    /// `source` identifies a recognized prompt's requester, for the re-prompt check in `autoFill`.
    private func unlockAndType(reason: String, target: AXUIElement, app: NSRunningApplication?, mode: Mode,
                               source: pid_t?) {
        guard !busy else { return }
        guard PinVault.isSet else { setPIN(); return }
        guard Typer.isTrusted(prompt: false) else {
            Typer.isTrusted(prompt: true)
            return
        }
        busy = true
        PinVault.unlock(reason: reason) { [weak self] result in
            DispatchQueue.main.async {
                guard var pin = try? result.get() else {
                    self?.busy = false
                    if case .failure(let error) = result { self?.report(error) }
                    return
                }
                guard let self else { PinVault.wipe(&pin); return }
                app?.activate(options: [])
                let ret = self.pressReturn
                self.waitForFocus(on: target, attempts: 20) { ok in
                    let outcome: Typer.Outcome
                    if !ok {
                        outcome = .focusLost
                    } else if mode == .fill {
                        outcome = Typer.fill(pin, into: target, pressReturn: ret)
                    } else {
                        outcome = Typer.type(pin, into: target)
                    }
                    PinVault.wipe(&pin)
                    self.busy = false
                    switch outcome {
                    case .filled: if let source { self.lastFill = (source, Date()) }
                    case .focusLost: NSSound.beep()
                    case .notSettable(let why):
                        self.showAlert("Could not fill the PIN.",
                                       why + "\n\nNothing was filled.")
                    }
                }
            }
        }
    }

    private func waitForFocus(on target: AXUIElement, attempts: Int, done: @escaping (Bool) -> Void) {
        if Typer.isFocused(target) {
            // Small extra delay so the field is ready for input.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { done(true) }
            return
        }
        guard attempts > 0, AX.isAlive(target) else { done(false); return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            self.waitForFocus(on: target, attempts: attempts - 1, done: done)
        }
    }

    private func report(_ error: Error) {
        if let la = error as? LAError {
            if [LAError.Code.userCancel, .systemCancel, .appCancel, .userFallback].contains(la.code) { return }
            if la.code == .biometryLockout {
                showAlert("Touch ID is locked.",
                          "Too many failed attempts. Unlock your Mac with your password, then try again.")
                return
            }
            if la.code == .biometryNotEnrolled || la.code == .biometryNotAvailable {
                showAlert("Touch ID is not available.", la.localizedDescription)
                return
            }
        }
        showAlert("Could not unlock the PIN.",
                  "\(error.localizedDescription)\n\nIf you changed your fingerprints, set the PIN again.")
    }

    // MARK: Settings actions

    @objc func setPIN() {
        let first = NSSecureTextField(frame: NSRect(x: 0, y: 30, width: 240, height: 24))
        let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        first.placeholderString = "YubiKey FIDO2 PIN"
        second.placeholderString = "Repeat PIN"
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 240, height: 54))
        box.addSubview(first); box.addSubview(second)

        let alert = NSAlert()
        alert.messageText = PinVault.isSet ? "Change stored PIN" : "Store your YubiKey PIN"
        alert.informativeText = "It is encrypted with a Secure Enclave key that only works after Touch ID. It never leaves this Mac."
        alert.accessoryView = box
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = first

        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        let pin = first.stringValue
        guard pin == second.stringValue else {
            showAlert("PINs don’t match.", ""); return setPIN()
        }
        guard pin.unicodeScalars.count >= 4, pin.utf8.count <= 63 else {
            showAlert("A FIDO2 PIN is at least 4 characters and at most 63 bytes.", ""); return setPIN()
        }
        do {
            try PinVault.store(pin: pin)
        } catch {
            showAlert("Could not store the PIN.", error.localizedDescription)
        }
    }

    @objc func removePIN() {
        do { try PinVault.remove() } catch { showAlert("Could not remove the PIN.", error.localizedDescription) }
    }

    @objc func toggleAutoDetect() {
        autoDetect.toggle()
        autoDetect ? watcher.start() : watcher.stop()
    }

    @objc func toggleReturn() { pressReturn.toggle() }

    @objc func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            showAlert("Could not change Launch at Login.",
                      "\(error.localizedDescription)\n\nMove TouchPIN.app to /Applications first.")
        }
    }

    /// Diagnostics: click into the PIN field within 3 s, then see what auto-detect sees.
    @objc func inspectFocused() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            guard let el = self.watcher.focusedElement() else {
                self.showAlert("No focused element found.", "Is Accessibility permission granted?")
                return
            }
            let text = PromptWatcher.inspect(el)?.report ?? "Focused element belongs to TouchPIN itself, or its process could not be determined."
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(text, forType: .string)
            self.showAlert("Focused field (copied to clipboard)", text)
        }
    }

    @objc func openAccessibility() {
        Typer.isTrusted(prompt: true)
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(url)
        }
    }

    /// Warning alert whose default (Return) button is Cancel. True if the user chose `action`.
    private func confirm(_ title: String, _ text: String, action: String) -> Bool {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = title
        a.informativeText = text
        a.addButton(withTitle: "Cancel")
        a.addButton(withTitle: action)
        NSApp.activate(ignoringOtherApps: true)
        return a.runModal() == .alertSecondButtonReturn
    }

    private func showAlert(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }
}
