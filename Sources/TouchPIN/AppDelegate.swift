import AppKit
import LocalAuthentication
import ServiceManagement

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let watcher = PromptWatcher()
    /// A Touch ID request is in progress. Auto-detect is paused meanwhile.
    private var busy = false {
        didSet { watcher.isPaused = busy; updateStatusIcon() }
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
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusIcon()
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

    // MARK: Status icon

    /// Template images from Resources/ (made by scripts/make-icons.swift), loaded once.
    private static let iconIdle = statusImage("MenuBarIcon")
    private static let iconBusy = statusImage("MenuBarIconBusy")

    private static func statusImage(_ name: String) -> NSImage? {
        // Bundled images are 18 pt tall and only as wide as the glyph, so the item hugs it.
        let image = Bundle.main.image(forResource: name)
            ?? NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)   // e.g. `swift run`, no bundle
        image?.isTemplate = true
        return image
    }

    private enum Status { case busy, noPIN, autoOff, ready }

    private var status: Status {
        busy ? .busy : !PinVault.isSet ? .noPIN : !autoDetect ? .autoOff : .ready
    }

    private var statusText: String {
        switch status {
        case .busy: "Waiting for Touch ID…"
        case .noPIN: "No PIN stored"
        case .autoOff: "Auto-detect off"
        case .ready: "Ready"
        }
    }

    /// Busy: key head filled. Auto-detect off or no PIN stored: dimmed.
    private func updateStatusIcon() {
        guard let button = statusItem?.button else { return }
        button.image = busy ? Self.iconBusy : Self.iconIdle
        button.appearsDisabled = status == .noPIN || status == .autoOff
        let tip = status == .ready ? "TouchPIN" : "TouchPIN — \(statusText)"
        button.toolTip = tip
        button.image?.accessibilityDescription = tip
    }

    // MARK: Menu (rebuilt each time it opens so state is current)

    /// Always the same rows; state only changes titles, checkmarks and which rows are enabled.
    func menuNeedsUpdate(_ menu: NSMenu) {
        updateStatusIcon()
        menu.removeAllItems()
        let set = PinVault.isSet
        let usable = set && !busy   // greyed out while a Touch ID request is in progress

        menu.addItem(statusRow())
        menu.addItem(.separator())
        menu.addItem(item("Type PIN", #selector(typePIN), symbol: "touchid",
                          subtitle: "Into the focused field", enabled: usable))
        menu.addItem(item("Copy PIN", #selector(copyPIN), symbol: "doc.on.doc",
                          subtitle: "Clipboard, cleared after 30 s", enabled: usable))
        menu.addItem(item("Auto-detect", #selector(toggleAutoDetect), symbol: "eye",
                          subtitle: "Safari and ssh PIN prompts", on: autoDetect))
        menu.addItem(.separator())
        menu.addItem(item(set ? "Change PIN…" : "Set PIN…", #selector(setPIN), symbol: "key",
                          subtitle: "Stored in the Secure Enclave"))
        menu.addItem(item("Remove PIN…", #selector(removePIN), symbol: "trash", enabled: set))
        menu.addItem(item("Press Return after PIN", #selector(toggleReturn), symbol: "return", on: pressReturn))
        menu.addItem(item("Launch at Login", #selector(toggleLogin), symbol: "power",
                          on: SMAppService.mainApp.status == .enabled))
        menu.addItem(item("Inspect Focused Field in 3 s", #selector(inspectFocused), symbol: "scope",
                          subtitle: "Diagnose auto-detect"))
        menu.addItem(.separator())
        let quit = item("Quit", #selector(NSApplication.terminate(_:)), symbol: "xmark.circle", key: "q")
        quit.target = NSApp
        menu.addItem(quit)
    }

    /// Top row: a colored dot and the current state. Without Accessibility permission it becomes
    /// a clickable warning that opens System Settings.
    private func statusRow() -> NSMenuItem {
        guard Typer.isTrusted(prompt: false) else {
            return item("Grant Accessibility Permission…", #selector(openAccessibility),
                        symbol: "exclamationmark.triangle.fill", subtitle: "Needed to fill the PIN")
        }
        let color: NSColor = switch status {
        case .ready: .systemGreen
        case .busy: .systemOrange
        case .noPIN, .autoOff: .systemGray
        }
        let row = item(statusText, nil, symbol: nil, enabled: false)
        row.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(pointSize: 8, weight: .regular).applying(.init(paletteColors: [color])))
        return row
    }

    /// One menu row. A disabled row gets no action, so the menu greys it out.
    private func item(_ title: String, _ action: Selector?, symbol: String?, subtitle: String? = nil,
                      on: Bool? = nil, enabled: Bool = true, key: String = "") -> NSMenuItem {
        let i = NSMenuItem(title: title, action: enabled ? action : nil, keyEquivalent: key)
        i.target = self
        i.subtitle = subtitle
        if let symbol { i.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
        if let on { i.state = on ? .on : .off }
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
            unlockAndType(reason: reason, target: el, app: app, mode: .fill, source: info.source,
                          programs: info.programs)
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
        unlockAndType(reason: reason, target: el, app: app, mode: .keystrokes, source: nil, programs: nil)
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
                guard var session = try? result.get() else {
                    if case .failure(let error) = result { self?.report(error) }
                    return
                }
                var pin = session.pin
                PinVault.wipe(&session.pin)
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
                      app: app, mode: .fill, source: match.source, programs: match.programs)
    }

    /// Touch ID, then puts the PIN into `target` only once it has keyboard focus again.
    /// `app` is re-activated first (focus left it for our confirmation alert).
    /// `source` identifies a recognized prompt's requester, for the re-prompt check in `autoFill`.
    /// `programs` (recognized prompts only) are checked against the trusted list after Touch ID: a new
    /// or changed one needs the user's OK, and all must be unchanged right before the PIN goes in.
    private func unlockAndType(reason: String, target: AXUIElement, app: NSRunningApplication?, mode: Mode,
                               source: pid_t?, programs: [Fingerprint.Observed]?) {
        guard !busy else { return }
        guard PinVault.isSet else { setPIN(); return }
        guard Typer.isTrusted(prompt: false) else {
            Typer.isTrusted(prompt: true)
            return
        }
        busy = true
        PinVault.unlock(reason: reason) { [weak self] result in
            DispatchQueue.main.async {
                guard var session = try? result.get() else {
                    self?.busy = false
                    if case .failure(let error) = result { self?.report(error) }
                    return
                }
                var pin = session.pin
                PinVault.wipe(&session.pin)
                guard let self else { PinVault.wipe(&pin); return }
                var app = app
                if let programs {
                    switch self.approve(programs, session: session) {
                    case .trusted: break
                    case .approved: app = AX.app(of: target)   // focus left the prompt for the alert
                    case .declined:
                        PinVault.wipe(&pin)
                        self.busy = false
                        return
                    }
                }
                app?.activate(options: [])
                let ret = self.pressReturn
                self.waitForFocus(on: target, attempts: 20) { ok in
                    let outcome: Typer.Outcome
                    if !ok {
                        outcome = .focusLost
                    } else if let programs, !Self.unchanged(programs) {
                        outcome = .notSettable("A program behind the prompt changed after it was checked.")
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

    private enum Approval { case trusted, approved, declined }

    /// Compares the prompt's programs with the trusted list; asks about new or changed ones and,
    /// if the user agrees, stores them.
    private func approve(_ programs: [Fingerprint.Observed], session: PinVault.Session) -> Approval {
        let known = Dictionary(session.trusted.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
        let pending = programs.map(\.program).filter { known[$0.path]?.hash != $0.hash }
        guard !pending.isEmpty else { return .trusted }

        var text = pending.map { p -> String in
            var lines = ["\(p.path)"]
            if let old = known[p.path] {
                lines.append("CHANGED since you approved it")
                lines.append("was: \(old.shortHash)" + (old.detail.map { " (\($0))" } ?? ""))
                lines.append("now: \(p.shortHash)" + (p.detail.map { " (\($0))" } ?? ""))
            } else {
                lines.append("not seen before: \(p.shortHash)" + (p.detail.map { " (\($0))" } ?? ""))
            }
            return lines.joined(separator: "\n")
        }.joined(separator: "\n\n")
        if session.trustedUnreadable {
            text = "The stored list of trusted programs could not be read (damaged or tampered with), "
                + "so every program is treated as new.\n\n" + text
        }
        text += "\n\nAn update (macOS, Safari, Homebrew openssh) or an edited ssh-askpass script explains a change."
            + " If you didn't expect one, cancel: nothing will be filled."
        guard confirm(pending.count == 1 ? "Trust this program with your PIN?" : "Trust these programs with your PIN?",
                      text, action: "Trust and Fill") else { return .declined }

        let paths = Set(pending.map(\.path))
        let list = session.trusted.filter { !paths.contains($0.path) } + pending
        do {
            try PinVault.saveTrusted(list, session: session)
        } catch {
            showAlert("Could not save the trusted programs.", "\(error.localizedDescription)\n\nNothing was filled.")
            return .declined
        }
        return .approved
    }

    /// True if every program still has the fingerprint that was checked.
    private static func unchanged(_ programs: [Fingerprint.Observed]) -> Bool {
        programs.allSatisfy { Fingerprint.compute($0.probe) == $0.program }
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
        updateStatusIcon()
    }

    @objc func removePIN() {
        guard confirm("Remove the stored PIN?",
                      "Auto-detect, Type PIN and Copy PIN stop working until you set it again.",
                      action: "Remove") else { return }
        do { try PinVault.remove() } catch { showAlert("Could not remove the PIN.", error.localizedDescription) }
        updateStatusIcon()
    }

    @objc func toggleAutoDetect() {
        autoDetect.toggle()
        autoDetect ? watcher.start() : watcher.stop()
        updateStatusIcon()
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
