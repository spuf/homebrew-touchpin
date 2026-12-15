import AppKit

@MainActor
final class PromptWatcher {
  struct Match {
    let element: AXUIElement
    let appName: String
    let source: pid_t
    let programs: [Fingerprint.Observed]
  }

  /// One kind of PIN prompt that auto-detect fills. Every check a prompt must pass is described here.
  struct Rule: Sendable {
    enum App: Sendable {
      case bundleID(String)
      case executable(String)
    }

    let name: String
    let app: App
    /// Code requirement the app's signature must satisfy.
    let requirement: String
    /// AX role of the sheet or window that holds the field.
    let container: String
    /// Regular expression one of the dialog's texts must match.
    let prompt: String
    let promptOptions: String.CompareOptions
    /// The dialog is an ssh-askpass script run by osascript, started by a trusted ssh binary.
    let askpass: Bool

    /// The app, plus for askpass its ssh parent and script: every one must be fingerprinted.
    var programCount: Int { askpass ? 3 : 1 }

    func matches(bundleID: String?, executablePath: String?) -> Bool {
      switch app {
      case .bundleID(let id): bundleID == id
      case .executable(let path): executablePath == path
      }
    }

    func matchesPrompt(_ text: String) -> Bool {
      text.range(of: prompt, options: promptOptions.union(.regularExpression)) != nil
    }
  }

  nonisolated static let rules: [Rule] = [
    Rule(
      name: "Safari security-key PIN sheet",
      app: .bundleID("com.apple.Safari"),
      requirement: #"identifier "com.apple.Safari" and anchor apple"#,
      container: kAXSheetRole,
      prompt: #"^\s*Enter the PIN to unlock your security key\b"#,
      promptOptions: .caseInsensitive,
      askpass: false),
    Rule(
      name: "ssh-askpass FIDO PIN dialog (osascript)",
      app: .executable("/usr/bin/osascript"),
      requirement: #"identifier "com.apple.osascript" and anchor apple"#,
      container: kAXWindowRole,
      prompt: #"^Enter PIN (and confirm user presence )?for (ECDSA|ED25519)-SK key "#,
      promptOptions: [],
      askpass: true),
  ]

  /// The rule whose app this is; only that rule can match a field in it.
  nonisolated static func candidate(bundleID: String?, executablePath: String?) -> Rule? {
    rules.first { $0.matches(bundleID: bundleID, executablePath: executablePath) }
  }

  nonisolated static func candidate(pid: pid_t) -> Rule? {
    candidate(
      bundleID: NSRunningApplication(processIdentifier: pid)?.bundleIdentifier,
      executablePath: Proc.executablePath(pid))
  }

  nonisolated static let sshParentPattern =
    #"^(?:/usr/(?:bin|libexec)"#
    + #"|/opt/homebrew/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/usr/local/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/opt/local/(?:bin|libexec))"#
    + #"/(?:ssh|ssh-add|ssh-agent|ssh-keygen|ssh-sk-helper)\z"#

  nonisolated static func isTrustedSSHParent(_ path: String) -> Bool {
    return path.range(of: sshParentPattern, options: .regularExpression) != nil
  }

  struct Inspection {
    let pid: pid_t
    let parentPID: pid_t?
    let role: String?
    let subrole: String?
    let appName: String
    let bundleID: String?
    let executablePath: String?
    let candidate: Rule?
    let inWebContent: Bool
    let containerRole: String?
    let fieldLabels: [String]
    let texts: [String]
    let textFieldCount: Int
    let dialogScanComplete: Bool
    let signatureOK: Bool?
    let scriptPath: String?
    let parentPath: String?
    let programs: [Fingerprint.Observed]
    /// The first collected text matching the candidate rule's prompt.
    let promptText: String?

    var isSecure: Bool { AX.isSecureField(role: role, subrole: subrole) }

    var isFromSSH: Bool {
      guard let scriptPath, let parentPath else { return false }
      return (scriptPath as NSString).lastPathComponent == "ssh-askpass"
        && PromptWatcher.isTrustedSSHParent(parentPath)
    }

    var rule: Rule? {
      guard let r = candidate, isSecure, !inWebContent, textFieldCount == 1, dialogScanComplete,
        signatureOK == true, containerRole == r.container, promptText != nil,
        programs.count == r.programCount, !r.askpass || isFromSSH
      else { return nil }
      return r
    }
    var isPinPrompt: Bool { rule != nil }
    var source: pid_t { rule?.askpass == true ? (parentPID ?? pid) : pid }

    var report: String {
      let programLines =
        programs.isEmpty
        ? "none"
        : programs.map { o in
          "\n  \(o.program.kind): \(o.program.path) \(o.program.summary)"
        }.joined()
      func yn(_ b: Bool) -> String { b ? "yes" : "no" }
      let labels =
        fieldLabels.isEmpty
        ? "none" : fieldLabels.map { "“\($0.prefix(80))”" }.joined(separator: ", ")
      let prompt = promptText.map { "“\($0.prefix(160))”" } ?? "none matching a rule"
      var ruleLine = "Rule: none (only Safari and osascript dialogs can match)"
      if let r = candidate {
        ruleLine = """
          Rule: \(r.name) — in \(r.container) \(yn(containerRole == r.container)), \
          prompt text \(yn(promptText != nil)), programs \(programs.count) of \(r.programCount)
          """
        if r.askpass {
          ruleLine += """
            \nssh-askpass: script \(scriptPath ?? "-"), started by \(parentPath ?? "-") \
            → \(yn(isFromSSH))
            """
        }
      }
      return """
        App: \(appName) (\(bundleID ?? "no bundle id"))
        Executable: \(executablePath ?? "?")
        Field: \(role ?? "?") / \(subrole ?? "-"), label \(labels)
        Secure field: \(yn(isSecure))
        In: \(containerRole ?? "?"), web page \(yn(inWebContent)), text fields \(textFieldCount)\
        \(dialogScanComplete ? "" : " (dialog too large, scan incomplete)")
        Apple signature: \(signatureOK.map(yn) ?? "not checked")
        Programs: \(programLines)
        Prompt text: \(prompt)
        \(ruleLine)
        → Auto-detect would trigger: \(rule.map { "YES — \($0.name)" } ?? "no")
        """
    }
  }

  var onPrompt: ((Match) -> Void)?
  var isPaused = false
  private var running = false
  private var activation: NSObjectProtocol?
  private var focusObserver: AXFocusObserver?
  private var fallback: Timer?
  private var handled: [AXUIElement] = []
  private var rejected: (element: AXUIElement, at: Date)?
  private var lastFill: (source: pid_t, at: Date)?
  /// How soon a rejected field is checked again, and how often the fallback check runs.
  private static let recheckInterval: TimeInterval = 2
  private static let repromptWindow: TimeInterval = 60
  private static let ownPID = ProcessInfo.processInfo.processIdentifier

  /// Checks the focused field when the frontmost app changes and, while a rule could match that
  /// app, whenever focus moves in it. A slow fallback check rechecks rejected fields, retries the
  /// observer (it fails before Accessibility permission is granted) and covers missed events.
  func start() {
    guard !running else { return }
    running = true
    activation = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
    ) { [weak self] note in
      let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
      let pid = app?.processIdentifier
      MainActor.assumeIsolated { self?.follow(pid) }
    }
    let t = Timer(timeInterval: Self.recheckInterval, repeats: true) { [weak self] _ in
      MainActor.assumeIsolated { self?.fallbackTick() }
    }
    t.tolerance = 0.5
    RunLoop.main.add(t, forMode: .default)
    fallback = t
    follow(NSWorkspace.shared.frontmostApplication?.processIdentifier)
  }

  func stop() {
    guard running else { return }
    running = false
    if let activation { NSWorkspace.shared.notificationCenter.removeObserver(activation) }
    activation = nil
    fallback?.invalidate()
    fallback = nil
    focusObserver = nil
    rejected = nil
  }

  /// Observes focus in the frontmost app, but only if a rule could match a field in it.
  private func follow(_ pid: pid_t?) {
    guard running else { return }
    if let pid, focusObserver?.pid != pid {
      focusObserver =
        Self.candidate(pid: pid) == nil
        ? nil : AXFocusObserver(pid: pid) { [weak self] in self?.tick() }
    }
    focusObserver?.fire()
  }

  private func fallbackTick() {
    let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier
    if let focusObserver, focusObserver.pid == pid {
      tick()
    } else {
      focusObserver = nil
      follow(pid)
    }
  }

  func markHandled(_ el: AXUIElement) {
    if !handled.contains(where: { CFEqual($0, el) }) { addHandled(el) }
    if let r = rejected, CFEqual(r.element, el) { rejected = nil }
  }

  /// Notes a fill, so a prompt from the same source soon after asks before filling again.
  func recordFill(from source: pid_t) { lastFill = (source, Date()) }
  func forgetFills() { lastFill = nil }
  func filledRecently(_ source: pid_t) -> Bool {
    guard let last = lastFill, last.source == source else { return false }
    return Date().timeIntervalSince(last.at) < Self.repromptWindow
  }

  /// Prunes dead elements only when the list grows, not on every check.
  private func addHandled(_ el: AXUIElement) {
    handled.removeAll { !AX.isAlive($0) }
    handled.append(el)
  }

  private func tick() {
    guard !isPaused, Typer.isTrusted(prompt: false) else { return }
    guard let el = AX.focusedElement() else { return }
    if let i = handled.firstIndex(where: { CFEqual($0, el) }) {
      if AX.isAlive(handled[i]) { return }
      handled.remove(at: i)
    }
    if let r = rejected, CFEqual(r.element, el),
      Date().timeIntervalSince(r.at) < Self.recheckInterval
    {
      return
    }
    let kind = AX.roleAndSubrole(el)
    guard AX.isSecureField(role: kind.role, subrole: kind.subrole) else { return }
    guard let info = Self.inspect(el, kind: kind, stopEarly: true), info.isPinPrompt else {
      rejected = (el, Date())
      return
    }
    rejected = nil
    addHandled(el)
    onPrompt?(
      Match(element: el, appName: info.appName, source: info.source, programs: info.programs))
  }

  static func inspect(
    _ el: AXUIElement, kind: (role: String?, subrole: String?)? = nil,
    stopEarly: Bool = false
  ) -> Inspection? {
    guard let pid = AX.pid(of: el), pid != ownPID else { return nil }
    let app = NSRunningApplication(processIdentifier: pid)
    let bundleID = app?.bundleIdentifier
    let exePath = Proc.executablePath(pid)
    let candidate = candidate(bundleID: bundleID, executablePath: exePath)
    // Only a rule's app can match; skip the AX walk for anything else.
    if stopEarly && candidate == nil { return nil }
    let kind = kind ?? AX.roleAndSubrole(el)

    var inWeb = false
    var container: AXUIElement?
    var containerRole: String?
    var current = el
    for _ in 0..<25 {
      guard let parent = AX.element(current, kAXParentAttribute) else { break }
      let role = AX.string(parent, kAXRoleAttribute)
      if role == "AXWebArea" { inWeb = true }
      if role == kAXSheetRole || role == kAXWindowRole || role == kAXPopoverRole
        || role == "AXDialog"
      {
        container = parent
        containerRole = role
        break
      }
      current = parent
    }
    if stopEarly && (inWeb || container == nil || containerRole != candidate?.container) {
      return nil
    }

    let fieldLabels = AX.labels(el, role: kind.role)
    var texts = fieldLabels
    var textFieldCount = 0
    var scanComplete = true
    if let container {
      texts += AX.labels(container, role: containerRole)
      var queue = AX.children(container)
      var head = 0
      while head < queue.count && head < 400 {
        let node = queue[head]
        head += 1
        let role = AX.string(node, kAXRoleAttribute)
        if role == "AXWebArea" { continue }
        if role == kAXTextFieldRole || role == AX.secureTextFieldRole || role == kAXTextAreaRole {
          textFieldCount += 1
          if stopEarly && textFieldCount > 1 { return nil }
        }
        texts += AX.labels(node, role: role)
        queue += AX.children(node)
      }
      scanComplete = head == queue.count
    }
    if stopEarly && (textFieldCount != 1 || !scanComplete) { return nil }

    var signatureOK: Bool?
    var scriptPath: String?
    var parentPath: String?
    var ppid: pid_t?
    var probes: [Fingerprint.Probe] = []
    if let candidate {
      signatureOK = Proc.satisfies(pid, requirement: candidate.requirement)
      probes = [.process(pid: pid, kind: "app")]
      if candidate.askpass {
        if let args = Proc.arguments(pid), args.count >= 2,
          (args[0] as NSString).lastPathComponent == "osascript"
        {
          scriptPath = args[1]
        }
        ppid = Proc.parentPID(pid)
        if let ppid {
          parentPath = Proc.executablePath(ppid)
          probes.append(.process(pid: ppid, kind: "ssh"))
        }
        if let scriptPath { probes.append(.script(argument: scriptPath, pid: pid)) }
      }
    }
    let observed = probes.compactMap(Fingerprint.observe)
    let programs = observed.count == probes.count ? observed : []

    return Inspection(
      pid: pid,
      parentPID: ppid,
      role: kind.role,
      subrole: kind.subrole,
      appName: app?.localizedName ?? "pid \(pid)",
      bundleID: bundleID,
      executablePath: exePath,
      candidate: candidate,
      inWebContent: inWeb,
      containerRole: containerRole,
      fieldLabels: fieldLabels,
      texts: texts,
      textFieldCount: textFieldCount,
      dialogScanComplete: scanComplete,
      signatureOK: signatureOK,
      scriptPath: scriptPath,
      parentPath: parentPath,
      programs: programs,
      promptText: candidate.flatMap { r in texts.first(where: r.matchesPrompt) })
  }
}
