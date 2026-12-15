import AppKit
import LocalAuthentication
import ServiceManagement

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private var statusItem: NSStatusItem!
  private let watcher = PromptWatcher()
  private var busy = false {
    didSet {
      watcher.isPaused = busy
      updateStatusIcon()
    }
  }
  private var lastFill: (source: pid_t, at: Date)?
  private static let repromptWindow: TimeInterval = 60

  private var pressReturn: Bool {
    get { UserDefaults.standard.bool(forKey: "pressReturn") }
    set { UserDefaults.standard.set(newValue, forKey: "pressReturn") }
  }
  private var autoDetect: Bool {
    get { UserDefaults.standard.bool(forKey: "autoDetect") }
    set { UserDefaults.standard.set(newValue, forKey: "autoDetect") }
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    UserDefaults.standard.register(defaults: ["pressReturn": true, "autoDetect": true])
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

  private static let iconIdle = statusImage("MenuBarIcon")
  private static let iconBusy = statusImage("MenuBarIconBusy")

  private static func statusImage(_ name: String) -> NSImage? {
    let image =
      Bundle.main.image(forResource: name)
      ?? NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)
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

  private func updateStatusIcon() {
    guard let button = statusItem?.button else { return }
    let status = status
    button.image = busy ? Self.iconBusy : Self.iconIdle
    button.appearsDisabled = status == .noPIN || status == .autoOff
    let tip = status == .ready ? "TouchPIN" : "TouchPIN — \(statusText)"
    button.toolTip = tip
    button.image?.accessibilityDescription = tip
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    updateStatusIcon()
    menu.removeAllItems()
    let set = PinVault.isSet
    let usable = set && !busy

    menu.addItem(statusRow())
    menu.addItem(.separator())
    menu.addItem(
      item(
        "Type PIN", #selector(typePIN), symbol: "touchid",
        subtitle: "Into the focused field", enabled: usable))
    menu.addItem(
      item(
        "Copy PIN", #selector(copyPIN), symbol: "doc.on.doc",
        subtitle: "Clipboard, cleared after 30 s", enabled: usable))
    menu.addItem(
      item(
        "Auto-detect", #selector(toggleAutoDetect), symbol: "eye",
        subtitle: "Safari and ssh PIN prompts", on: autoDetect))
    menu.addItem(.separator())
    menu.addItem(
      item(
        set ? "Change PIN…" : "Set PIN…", #selector(setPIN), symbol: "key",
        subtitle: "Stored in the Secure Enclave", enabled: !busy))
    menu.addItem(item("Remove PIN…", #selector(removePIN), symbol: "trash", enabled: usable))
    menu.addItem(
      item("Press Return after PIN", #selector(toggleReturn), symbol: "return", on: pressReturn))
    menu.addItem(
      item(
        "Launch at Login", #selector(toggleLogin), symbol: "power",
        on: SMAppService.mainApp.status == .enabled))
    menu.addItem(
      item(
        "Inspect Focused Field in 3 s", #selector(inspectFocused), symbol: "scope",
        subtitle: "Diagnose auto-detect"))
    menu.addItem(.separator())
    let quit = item(
      "Quit", #selector(NSApplication.terminate(_:)), symbol: "xmark.circle", key: "q")
    quit.target = NSApp
    menu.addItem(quit)
  }

  private func statusRow() -> NSMenuItem {
    guard Typer.isTrusted(prompt: false) else {
      return item(
        "Grant Accessibility Permission…", #selector(openAccessibility),
        symbol: "exclamationmark.triangle.fill", subtitle: "Needed to fill the PIN")
    }
    let color: NSColor =
      switch status {
      case .ready: .systemGreen
      case .busy: .systemOrange
      case .noPIN, .autoOff: .systemGray
      }
    let row = item(statusText, nil, symbol: nil, enabled: false)
    row.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
      .withSymbolConfiguration(
        .init(pointSize: 8, weight: .regular).applying(.init(paletteColors: [color])))
    return row
  }

  private func item(
    _ title: String, _ action: Selector?, symbol: String?, subtitle: String? = nil,
    on: Bool? = nil, enabled: Bool = true, key: String = ""
  ) -> NSMenuItem {
    let i = NSMenuItem(title: title, action: enabled ? action : nil, keyEquivalent: key)
    i.target = self
    i.subtitle = subtitle
    if let symbol { i.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil) }
    if let on { i.state = on ? .on : .off }
    return i
  }

  /// A recognized PIN prompt: filled via AXValue after checking its programs. Without one, the PIN
  /// is typed as keystrokes.
  private typealias Prompt = (source: pid_t, programs: [Fingerprint.Observed])

  @objc func typePIN() {
    guard let el = AX.focusedElement(), let info = PromptWatcher.inspect(el) else {
      showAlert(
        "No field to fill", "Click into the PIN field first, then choose Type PIN from the menu.")
      return
    }
    let app = AX.app(of: el)

    if info.isPinPrompt {
      guard okToFill(info.source, appName: info.appName) else { return }
      watcher.markHandled(el)
      unlockAndType(
        appName: info.appName, target: el, app: app, prompt: (info.source, info.programs))
      return
    }

    var why = "The focused field in \(info.appName) is not a recognized security-key PIN prompt."
    if info.inWebContent {
      why += " It is part of a web page."
    } else if !info.isSecure {
      why += " It is not a password field, so the PIN would be visible there."
    }
    guard
      confirm(
        "Type your PIN into this field?",
        why + """
          \n\nThe PIN will be typed as keystrokes (Return is not pressed). \
          Only continue if this really is your security key's PIN prompt.
          """,
        action: "Type PIN")
    else { return }
    unlockAndType(appName: info.appName, target: el, app: app, prompt: nil)
  }

  private static let clipboardSeconds: TimeInterval = 30

  @objc func copyPIN() {
    guard canUnlock() else { return }
    busy = true
    Task { [weak self] in
      guard let self,
        var (pin, _) = await self.unlock(reason: "copy your security key PIN to the clipboard")
      else { return }
      self.busy = false
      let text = String(decoding: pin, as: UTF8.self)
      PinVault.wipe(&pin)
      let pb = NSPasteboard.general
      pb.prepareForNewContents(with: .currentHostOnly)
      pb.setString(text, forType: .string)
      pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
      pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
      let count = pb.changeCount
      self.clipboardPINChangeCount = count
      DispatchQueue.main.asyncAfter(wallDeadline: .now() + Self.clipboardSeconds) {
        if pb.changeCount == count { pb.clearContents() }
      }
    }
  }

  private var clipboardPINChangeCount: Int?

  func applicationWillTerminate(_ notification: Notification) {
    let pb = NSPasteboard.general
    if let count = clipboardPINChangeCount, pb.changeCount == count { pb.clearContents() }
  }

  /// Shared guards before any Touch ID unlock: not already busy, and a PIN is stored.
  private func canUnlock() -> Bool {
    guard !busy else { return false }
    guard PinVault.isSet else {
      setPIN()
      return false
    }
    return true
  }

  /// Unlocks the vault and moves the PIN out of the session. On failure clears `busy` and reports.
  private func unlock(reason: String) async -> (pin: [UInt8], session: PinVault.Session)? {
    do {
      var session = try await PinVault.unlock(reason: reason)
      var pin: [UInt8] = []
      swap(&pin, &session.pin)
      return (pin, session)
    } catch {
      busy = false
      report(error)
      return nil
    }
  }

  private func autoFill(_ match: PromptWatcher.Match) {
    var app: NSRunningApplication?
    if isRecentFill(match.source) {
      guard confirmFillAgain(match.appName) else { return }
      app = AX.app(of: match.element)
    }
    unlockAndType(
      appName: match.appName, target: match.element, app: app,
      prompt: (match.source, match.programs))
  }

  private func isRecentFill(_ source: pid_t) -> Bool {
    guard let last = lastFill, last.source == source else { return false }
    return Date().timeIntervalSince(last.at) < Self.repromptWindow
  }

  /// True unless the same source asked again right after a fill and the user declines to refill.
  private func okToFill(_ source: pid_t, appName: String) -> Bool {
    !isRecentFill(source) || confirmFillAgain(appName)
  }

  private func confirmFillAgain(_ appName: String) -> Bool {
    confirm(
      "Fill the PIN again?",
      """
      \(appName) is asking for the PIN again right after TouchPIN filled it. \
      If the stored PIN is wrong, each try uses up one of your security key's PIN attempts \
      (after 8 wrong tries the key must be reset).

      If the PIN was rejected, cancel and update it with Change PIN…
      """,
      action: "Fill Again")
  }

  private func unlockAndType(
    appName: String, target: AXUIElement, app: NSRunningApplication?, prompt: Prompt?
  ) {
    guard canUnlock() else { return }
    guard Typer.isTrusted(prompt: true) else { return }
    busy = true
    let reason = "type your security key PIN into \(appName)"
    Task { [weak self] in
      guard let self, case (var pin, let session)? = await self.unlock(reason: reason) else {
        return
      }
      var app = app
      if let prompt {
        switch self.approve(prompt.programs, session: session) {
        case .trusted: break
        case .approved: app = AX.app(of: target)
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
        } else if let prompt {
          outcome =
            Self.unchanged(prompt.programs)
            ? Typer.fill(pin, into: target, pressReturn: ret)
            : .failed("A program behind the prompt changed after it was checked.")
        } else {
          outcome = Typer.type(pin, into: target)
        }
        PinVault.wipe(&pin)
        self.busy = false
        switch outcome {
        case .filled: if let prompt { self.lastFill = (prompt.source, Date()) }
        case .focusLost: NSSound.beep()
        case .failed(let why):
          self.showAlert("Could not fill the PIN", why + "\n\n" + Self.nothingFilled)
        }
      }
    }
  }

  private enum Approval { case trusted, approved, declined }

  private func approve(_ programs: [Fingerprint.Observed], session: PinVault.Session) -> Approval {
    let known = Dictionary(session.trusted.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
    let pending = programs.map(\.program).filter { known[$0.path]?.hash != $0.hash }
    guard !pending.isEmpty else { return .trusted }

    var text = pending.map { p -> String in
      var lines = [p.path]
      if let old = known[p.path] {
        lines.append("CHANGED since you approved it")
        lines.append("was: \(old.summary)")
        lines.append("now: \(p.summary)")
      } else {
        lines.append("not seen before: \(p.summary)")
      }
      return lines.joined(separator: "\n")
    }.joined(separator: "\n\n")
    if session.trustedUnreadable {
      text = """
        The stored list of trusted programs could not be read (damaged or tampered with), \
        so every program is treated as new.


        """ + text
    }
    text += """
      \n\nAn update (macOS, Safari, Homebrew openssh) or an edited ssh-askpass script explains \
      a change. If you didn't expect one, cancel: nothing will be filled.
      """
    guard
      confirm(
        pending.count == 1
          ? "Trust this program with your PIN?" : "Trust these programs with your PIN?",
        text, action: "Trust and Fill")
    else { return .declined }

    let paths = Set(pending.map(\.path))
    let list = session.trusted.filter { !paths.contains($0.path) } + pending
    do {
      try PinVault.saveTrusted(list, session: session)
    } catch {
      showAlert("Could not save the trusted programs", error: error, hint: Self.nothingFilled)
      return .declined
    }
    return .approved
  }

  private static func unchanged(_ programs: [Fingerprint.Observed]) -> Bool {
    programs.allSatisfy { Fingerprint.compute($0.probe) == $0.program }
  }

  private func waitForFocus(on target: AXUIElement, attempts: Int, done: @escaping (Bool) -> Void) {
    if Typer.isFocused(target) {
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { done(true) }
      return
    }
    guard attempts > 0, AX.isAlive(target) else {
      done(false)
      return
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
      self.waitForFocus(on: target, attempts: attempts - 1, done: done)
    }
  }

  private func report(_ error: Error) {
    if let la = error as? LAError {
      switch la.code {
      case .userCancel, .systemCancel, .appCancel, .userFallback:
        return
      case .biometryLockout:
        showAlert(
          "Touch ID is locked",
          "Too many failed attempts. Unlock your Mac with your password, then try again.")
        return
      case .biometryNotEnrolled, .biometryNotAvailable:
        showAlert("Touch ID is not available", la.localizedDescription)
        return
      default:
        break
      }
    }
    showAlert(
      "Could not unlock the PIN", error: error,
      hint: error is PinVault.VaultError
        ? nil : "If you changed your fingerprints, set the PIN again.")
  }

  @objc func setPIN() {
    guard !busy else { return }
    let first = NSSecureTextField(frame: NSRect(x: 0, y: 30, width: 240, height: 24))
    let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
    first.placeholderString = "YubiKey FIDO2 PIN"
    second.placeholderString = "Repeat PIN"
    let box = NSView(frame: NSRect(x: 0, y: 0, width: 240, height: 54))
    box.addSubview(first)
    box.addSubview(second)

    let intro =
      "It is encrypted with a Secure Enclave key that only works after Touch ID. It never leaves this Mac."
    let alert = NSAlert()
    alert.messageText = PinVault.isSet ? "Change stored PIN" : "Store your YubiKey PIN"
    alert.informativeText = intro
    alert.accessoryView = box
    alert.addButton(withTitle: "Save")
    alert.addButton(withTitle: "Cancel")
    alert.window.initialFirstResponder = first

    NSApp.activate(ignoringOtherApps: true)
    var pin = ""
    while true {
      guard alert.runModal() == .alertFirstButtonReturn else { return }
      pin = first.stringValue
      let problem =
        pin != second.stringValue
        ? "The PINs don’t match."
        : pin.unicodeScalars.count < 4 || pin.utf8.count > 63
          ? "A FIDO2 PIN is at least 4 characters and at most 63 bytes." : nil
      guard let problem else { break }
      alert.informativeText = problem + "\n\n" + intro
    }
    do {
      try PinVault.store(pin: pin)
      lastFill = nil
    } catch {
      showAlert("Could not store the PIN", error: error)
    }
    updateStatusIcon()
  }

  @objc func removePIN() {
    guard !busy else { return }
    guard
      confirm(
        "Remove the stored PIN?",
        "Auto-detect, Type PIN and Copy PIN stop working until you set it again.",
        action: "Remove")
    else { return }
    do {
      try PinVault.remove()
      lastFill = nil
    } catch {
      showAlert("Could not remove the PIN", error: error)
    }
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
      showAlert(
        "Could not change Launch at Login", error: error,
        hint: "Move TouchPIN.app to /Applications first.")
    }
  }

  @objc func inspectFocused() {
    DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
      guard let el = AX.focusedElement() else {
        self.showAlert(
          "No focused element found", "Check that TouchPIN has Accessibility permission.")
        return
      }
      let text =
        PromptWatcher.inspect(el)?.report
        ?? "Focused element belongs to TouchPIN itself, or its process could not be determined."
      let pb = NSPasteboard.general
      pb.clearContents()
      pb.setString(text, forType: .string)
      self.showAlert("Focused field (copied to clipboard)", text)
    }
  }

  @objc func openAccessibility() {
    Typer.isTrusted(prompt: true)
    if let url = URL(
      string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
    {
      NSWorkspace.shared.open(url)
    }
  }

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

  private static let nothingFilled = "Nothing was filled."

  /// Shows the error's description, its recovery suggestion if any, then `hint`.
  private func showAlert(_ title: String, error: Error, hint: String? = nil) {
    let suggestion = (error as? LocalizedError)?.recoverySuggestion
    showAlert(
      title,
      [error.localizedDescription, suggestion, hint].compactMap { $0 }.joined(separator: "\n\n"))
  }

  private func showAlert(_ title: String, _ text: String) {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = text
    NSApp.activate(ignoringOtherApps: true)
    a.runModal()
  }
}
