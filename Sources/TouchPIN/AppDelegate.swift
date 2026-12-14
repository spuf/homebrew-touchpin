import AppKit
import Carbon
import LocalAuthentication
import ServiceManagement

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var hotKey: HotKey?
    private let watcher = PromptWatcher()
    private var busy = false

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

        // ⌃⌥P — manual fallback
        hotKey = HotKey(keyCode: UInt32(kVK_ANSI_P),
                        modifiers: UInt32(controlKey | optionKey)) { [weak self] in
            self?.typePIN()
        }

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

        let type = NSMenuItem(title: "Type PIN", action: set ? #selector(typePIN) : nil, keyEquivalent: "p")
        type.keyEquivalentModifierMask = [.control, .option]
        type.target = self
        menu.addItem(type)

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

        if hotKey == nil {
            let warn = NSMenuItem(title: "⚠︎ Hotkey ⌃⌥P is used by another app", action: nil, keyEquivalent: "")
            menu.addItem(warn)
        }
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

    /// Hotkey / menu: type into whatever is focused.
    @objc func typePIN() {
        unlockAndType(reason: "type your security key PIN", target: nil)
    }

    /// Auto-detect: Touch ID pops up as soon as a PIN field gets focus.
    private func autoFill(_ match: PromptWatcher.Match) {
        unlockAndType(reason: "type your security key PIN into \(match.appName)", target: match.element)
    }

    private func unlockAndType(reason: String, target: AXUIElement?) {
        guard !busy else { return }
        guard PinVault.isSet else { setPIN(); return }
        guard Typer.isTrusted(prompt: false) else {
            Typer.isTrusted(prompt: true)
            return
        }
        busy = true
        PinVault.unlock(reason: reason) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let pin):
                    let ret = self.pressReturn
                    if let target {
                        // Only type once focus is back on the same PIN field.
                        self.waitForFocus(on: target, attempts: 20) { ok in
                            if ok { Typer.type(pin, pressReturn: ret) } else { NSSound.beep() }
                            self.busy = false
                        }
                    } else {
                        // Let focus return from the Touch ID dialog.
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                            Typer.type(pin, pressReturn: ret)
                            self.busy = false
                        }
                    }
                case .failure(let error):
                    self.busy = false
                    self.report(error)
                }
            }
        }
    }

    private func waitForFocus(on target: AXUIElement, attempts: Int, done: @escaping (Bool) -> Void) {
        if let focused = watcher.focusedElement(), CFEqual(focused, target) {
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
            if [LAError.Code.userCancel, .systemCancel, .appCancel].contains(la.code) { return }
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
        guard (4...63).contains(pin.utf8.count) else {
            showAlert("A FIDO2 PIN is 4–63 characters.", ""); return setPIN()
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
            let text = PromptWatcher.inspect(el)?.report ?? "Focused element belongs to TouchPIN itself."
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

    private func showAlert(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }
}
