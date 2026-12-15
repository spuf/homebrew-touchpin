import AppKit
import ApplicationServices
import Security

// MARK: - Small Accessibility helpers

enum AX {
  /// AXUIElement is an immutable CF reference; the SDK just does not mark it Sendable.
  nonisolated(unsafe) private static let systemWide: AXUIElement = {
    let e = AXUIElementCreateSystemWide()
    AXUIElementSetMessagingTimeout(e, 0.25)
    return e
  }()

  /// The UI element that currently has keyboard focus, in any app.
  static func focusedElement() -> AXUIElement? {
    element(systemWide, kAXFocusedUIElementAttribute)
  }

  static func attr(_ el: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    return AXUIElementCopyAttributeValue(el, name as CFString, &value) == .success ? value : nil
  }
  static func string(_ el: AXUIElement, _ name: String) -> String? {
    attr(el, name) as? String
  }
  static func element(_ el: AXUIElement, _ name: String) -> AXUIElement? {
    guard let v = attr(el, name), CFGetTypeID(v) == AXUIElementGetTypeID() else { return nil }
    return (v as! AXUIElement)
  }
  static func children(_ el: AXUIElement) -> [AXUIElement] {
    // `as? [AXUIElement]` doesn't check CF type IDs, so filter explicitly.
    guard let list = attr(el, kAXChildrenAttribute) as? [CFTypeRef] else { return [] }
    return list.compactMap {
      CFGetTypeID($0) == AXUIElementGetTypeID() ? ($0 as! AXUIElement) : nil
    }
  }
  /// False only when the element is definitely gone (window closed).
  static func isAlive(_ el: AXUIElement) -> Bool {
    var v: CFTypeRef?
    return AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &v) != .invalidUIElement
  }
  /// Role and subrole in one round trip.
  static func roleAndSubrole(_ el: AXUIElement) -> (role: String?, subrole: String?) {
    var values: CFArray?
    let names = [kAXRoleAttribute, kAXSubroleAttribute] as CFArray
    guard AXUIElementCopyMultipleAttributeValues(el, names, [], &values) == .success,
      let list = values as? [Any], list.count == 2
    else { return (nil, nil) }
    return (list[0] as? String, list[1] as? String)
  }
  static let secureTextFieldRole = "AXSecureTextField"
  static func isSecureField(role: String?, subrole: String?) -> Bool {
    subrole == kAXSecureTextFieldSubrole || role == secureTextFieldRole
  }
  /// The app that owns an element.
  static func app(of el: AXUIElement) -> NSRunningApplication? {
    var pid: pid_t = 0
    guard AXUIElementGetPid(el, &pid) == .success else { return nil }
    return NSRunningApplication(processIdentifier: pid)
  }
  /// Human-readable labels of an element (never reads a secure field's value).
  static func labels(_ el: AXUIElement) -> [String] {
    labels(el, role: string(el, kAXRoleAttribute))
  }
  /// Same, for an element whose role was already fetched.
  static func labels(_ el: AXUIElement, role: String?) -> [String] {
    var out: [String] = []
    for name in [
      kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute, "AXPlaceholderValue",
    ] {
      if let s = string(el, name), !s.isEmpty { out.append(s) }
    }
    if role == kAXStaticTextRole, let s = string(el, kAXValueAttribute), !s.isEmpty {
      out.append(s)
    }
    if let titleEl = element(el, kAXTitleUIElementAttribute),
      let s = string(titleEl, kAXValueAttribute)
    {
      out.append(s)
    }
    return out
  }
}

// MARK: - Watcher

/// Polls the focused UI element (4×/s) and reports when it is one of exactly two known PIN prompts:
///   1. Safari's "Use Security Key" sheet ("Enter the PIN to unlock your security key.")
///   2. OpenSSH's FIDO PIN prompt shown by ssh-askpass through osascript
///      ("Enter PIN [and confirm user presence] for ED25519-SK key …")
/// Anything else, including web-page fields and lookalike apps, is ignored.
@MainActor
final class PromptWatcher {
  struct Match {
    let element: AXUIElement
    let appName: String
    /// The process that asked: the ssh client for ssh-askpass, else the app itself.
    /// A new prompt from the same source right after a fill means the PIN was likely rejected.
    let source: pid_t
    /// Fingerprints of every program involved, checked against the trusted list after Touch ID.
    let programs: [Fingerprint.Observed]
  }

  /// The two prompts auto-detect accepts. Prompts are matched on their English wording.
  enum Rule: String {
    case safariSecurityKey = "Safari security-key PIN sheet"
    case sshAskpass = "ssh-askpass FIDO PIN dialog (osascript)"
  }

  nonisolated static let safariBundleID = "com.apple.Safari"
  nonisolated static let osascriptPath = "/usr/bin/osascript"
  /// Must start a label (not appear inside one), so server-supplied text can't embed it.
  nonisolated static let safariPrompt = #"^\s*Enter the PIN to unlock your security key\b"#
  /// OpenSSH (sk-usbhid / ssh-sk-client) wording, for ECDSA-SK and ED25519-SK keys.
  nonisolated static let sshPrompt =
    #"^Enter PIN (and confirm user presence )?for (ECDSA|ED25519)-SK key "#

  /// Code-signing requirements: a bundle ID alone can be claimed by any app.
  nonisolated static let safariRequirement = #"identifier "com.apple.Safari" and anchor apple"#
  nonisolated static let osascriptRequirement =
    #"identifier "com.apple.osascript" and anchor apple"#
  /// OpenSSH programs that run SSH_ASKPASS for a FIDO PIN, by their real (symlink-resolved) path.
  /// A matching name alone is not enough: any program can call itself "ssh". Accepted locations are
  /// the system folders (SIP-protected), Homebrew (Apple silicon and Intel, incl. its Cellar) and MacPorts.
  /// Note: Homebrew and MacPorts folders are writable by their owner, so they are trusted less than /usr.
  nonisolated static let sshParentPattern =
    #"^(?:/usr/(?:bin|libexec)"#
    + #"|/opt/homebrew/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/usr/local/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/opt/local/(?:bin|libexec))"#
    // \z, not $: `$` also matches before a trailing newline.
    + #"/(?:ssh|ssh-add|ssh-agent|ssh-keygen|ssh-sk-helper)\z"#

  /// `path` comes from proc_pidpath, which is already canonical (no symlinks, "." or "..").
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
    let inWebContent: Bool
    let containerRole: String?
    /// The field's own labels (title, placeholder, …). Never its value.
    let fieldLabels: [String]
    /// Field labels plus the dialog's texts; searched for the two known prompts.
    let texts: [String]
    /// Text input fields in the dialog (a PIN prompt has exactly one).
    let textFieldCount: Int
    /// False if the dialog was too large to scan completely (then `textFieldCount` is unreliable).
    let dialogScanComplete: Bool
    /// Whether the process passed the Apple code-signing check for its rule (nil = not checked).
    let signatureOK: Bool?
    /// For osascript: the script it runs and the process that started it.
    let scriptPath: String?
    let parentPath: String?
    /// Fingerprints of the programs behind the prompt (only for Safari / osascript).
    let programs: [Fingerprint.Observed]
    /// The first collected text matching each known prompt; matched once in `inspect`.
    let safariText: String?
    let sshText: String?

    var isSecure: Bool { AX.isSecureField(role: role, subrole: subrole) }

    var isSafariSheet: Bool {
      bundleID == PromptWatcher.safariBundleID && containerRole == kAXSheetRole
    }
    var hasSafariText: Bool { safariText != nil }
    var isOsascriptWindow: Bool {
      executablePath == PromptWatcher.osascriptPath && containerRole == kAXWindowRole
    }
    var hasSSHText: Bool { sshText != nil }
    /// osascript runs a script named ssh-askpass, started by an OpenSSH program.
    var isFromSSH: Bool {
      guard let scriptPath, let parentPath else { return false }
      return (scriptPath as NSString).lastPathComponent == "ssh-askpass"
        && PromptWatcher.isTrustedSSHParent(parentPath)
    }

    /// Web-page fields are never matched, so the PIN can't be typed into a website.
    /// A program whose fingerprint can't be taken fails the rule.
    var rule: Rule? {
      guard isSecure, !inWebContent, textFieldCount == 1, dialogScanComplete, signatureOK == true
      else { return nil }
      if isSafariSheet && hasSafariText && programs.count == 1 { return .safariSecurityKey }
      if isOsascriptWindow && hasSSHText && isFromSSH && programs.count == 3 { return .sshAskpass }
      return nil
    }
    var isPinPrompt: Bool { rule != nil }
    /// See `Match.source`.
    var source: pid_t { rule == .sshAskpass ? (parentPID ?? pid) : pid }

    /// Only the field itself, plus the one prompt sentence that matched (if any).
    var report: String {
      let programLines =
        programs.isEmpty
        ? "none"
        : programs.map { o in
          "\n  \(o.program.kind): \(o.program.path) \(o.program.shortHash)"
            + (o.program.detail.map { " (\($0))" } ?? "")
        }.joined()
      func yn(_ b: Bool) -> String { b ? "yes" : "no" }
      let labels =
        fieldLabels.isEmpty
        ? "none" : fieldLabels.map { "“\($0.prefix(80))”" }.joined(separator: ", ")
      let prompt =
        (safariText ?? sshText).map { "“\($0.prefix(160))”" } ?? "none of the two known prompts"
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
        Safari rule: Safari sheet \(yn(isSafariSheet)), text \(yn(hasSafariText))
        ssh rule: osascript window \(yn(isOsascriptWindow)), text \(yn(hasSSHText)), \
        script \(scriptPath ?? "-"), started by \(parentPath ?? "-") → \(yn(isFromSSH))
        → Auto-detect would trigger: \(rule.map { "YES — \($0.rawValue)" } ?? "no")
        """
    }
  }

  var onPrompt: ((Match) -> Void)?
  /// While true (the app is busy filling or copying), fields are not looked at, and a prompt that
  /// appears meanwhile is picked up once it is false again.
  var isPaused = false
  private var timer: Timer?
  /// PIN fields that already fired (or were filled via Type PIN). Each is forgotten only when it
  /// disappears, so switching between prompts or toggling auto-detect doesn't fire one again.
  private var handled: [AXUIElement] = []
  /// Last focused secure field that was not a PIN prompt, and when it was checked.
  /// It is re-checked only every `recheckInterval`, not on every tick.
  private var rejected: (element: AXUIElement, at: Date)?
  private static let recheckInterval: TimeInterval = 2
  private static let ownPID = ProcessInfo.processInfo.processIdentifier

  func start() {
    guard timer == nil else { return }
    // Scheduled on the main run loop below, so the block always runs on the main thread.
    let t = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
      MainActor.assumeIsolated { self?.tick() }
    }
    // Default mode only: no ticks while one of TouchPIN's own alerts is running modally.
    RunLoop.main.add(t, forMode: .default)
    timer = t
  }

  func stop() {
    timer?.invalidate()
    timer = nil
    rejected = nil
  }

  /// Marks `el` as dealt with, so auto-detect won't fire for it.
  func markHandled(_ el: AXUIElement) {
    if !handled.contains(where: { CFEqual($0, el) }) { handled.append(el) }
    if let r = rejected, CFEqual(r.element, el) { rejected = nil }
  }

  private func tick() {
    guard !isPaused, AXIsProcessTrusted() else { return }
    // Each PIN field triggers once; it is forgotten only when it disappears.
    handled.removeAll { !AX.isAlive($0) }
    guard let el = AX.focusedElement() else { return }
    if handled.contains(where: { CFEqual($0, el) }) { return }
    if let r = rejected, CFEqual(r.element, el),
      Date().timeIntervalSince(r.at) < Self.recheckInterval
    {
      return
    }
    // Cheap pre-check: only secure text fields can match, so skip the full inspection otherwise.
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

  /// Everything auto-detect looks at for `el`. With `stopEarly`, returns nil as soon as the field
  /// can't be a PIN prompt (web page, or no dialog around it), skipping the costly dialog scan.
  /// `kind` is the field's role and subrole, if the caller already fetched them.
  static func inspect(
    _ el: AXUIElement, kind: (role: String?, subrole: String?)? = nil,
    stopEarly: Bool = false
  ) -> Inspection? {
    var pid: pid_t = 0
    guard AXUIElementGetPid(el, &pid) == .success, pid != ownPID else { return nil }
    let app = NSRunningApplication(processIdentifier: pid)

    // Walk up: note whether we're inside a web page, and find the nearest sheet/dialog/window.
    var inWeb = false
    var container: AXUIElement?
    var containerRole: String?
    var current = el
    for _ in 0..<25 {
      guard let parent = AX.element(current, kAXParentAttribute) else { break }
      let role = AX.string(parent, kAXRoleAttribute)
      if role == "AXWebArea" { inWeb = true }
      if role == kAXSheetRole || role == kAXWindowRole || role == "AXPopover" || role == "AXDialog"
      {
        container = parent
        containerRole = role
        break
      }
      current = parent
    }
    if stopEarly && (inWeb || container == nil) { return nil }

    let fieldLabels = AX.labels(el)
    var texts = fieldLabels
    var textFieldCount = 0
    var scanComplete = true
    if let container {
      texts += AX.labels(container)
      // Breadth-first over the dialog, skipping any embedded web page content.
      var queue = AX.children(container)
      var visited = 0
      while !queue.isEmpty && visited < 400 {
        let node = queue.removeFirst()
        visited += 1
        let role = AX.string(node, kAXRoleAttribute)
        if role == "AXWebArea" { continue }
        if role == kAXTextFieldRole || role == AX.secureTextFieldRole || role == kAXTextAreaRole {
          textFieldCount += 1
          if stopEarly && textFieldCount > 1 { return nil }
        }
        texts += AX.labels(node, role: role)
        queue += AX.children(node)
      }
      // Stopped at the limit: fields past it weren't counted, so the count can't be trusted.
      scanComplete = queue.isEmpty
    }

    let bundleID = app?.bundleIdentifier
    let exePath = Self.executablePath(pid)

    // Signature and process checks are only worth doing for the two candidate apps.
    var signatureOK: Bool?
    var scriptPath: String?
    var parentPath: String?
    var ppid: pid_t?
    var probes: [Fingerprint.Probe] = []
    if bundleID == safariBundleID {
      signatureOK = satisfies(pid, requirement: safariRequirement)
      probes = [.process(pid: pid, kind: "app")]
    } else if exePath == osascriptPath {
      signatureOK = satisfies(pid, requirement: osascriptRequirement)
      // argv: osascript <script> <prompt…>. For a #! script the kernel sets argv[0] to the
      // interpreter. Requiring it also catches an empty argv[0] that the parser can't tell from
      // padding, which would shift the arguments and make us fingerprint the wrong script.
      if let args = arguments(pid), args.count >= 2,
        (args[0] as NSString).lastPathComponent == "osascript"
      {
        scriptPath = args[1]
      }
      ppid = parentPID(pid)
      if let ppid { parentPath = executablePath(ppid) }
      probes = [.process(pid: pid, kind: "app")]
      if let ppid { probes.append(.process(pid: ppid, kind: "ssh")) }
      if let scriptPath { probes.append(.script(argument: scriptPath, pid: pid)) }
    }
    // All or nothing: a missing fingerprint leaves the list short, which fails the rule.
    let observed = probes.compactMap(Fingerprint.observe)
    let programs = observed.count == probes.count ? observed : []

    let kind = kind ?? AX.roleAndSubrole(el)
    return Inspection(
      pid: pid,
      parentPID: ppid,
      role: kind.role,
      subrole: kind.subrole,
      appName: app?.localizedName ?? "pid \(pid)",
      bundleID: bundleID,
      executablePath: exePath,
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
      safariText: texts.first {
        $0.range(of: safariPrompt, options: [.regularExpression, .caseInsensitive]) != nil
      },
      sshText: texts.first { $0.range(of: sshPrompt, options: .regularExpression) != nil })
  }

  /// True if the running process `pid` is validly signed and satisfies `requirement`.
  nonisolated static func satisfies(_ pid: pid_t, requirement: String) -> Bool {
    guard let code = code(of: pid) else { return false }
    var req: SecRequirement?
    guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess,
      let req
    else {
      return false
    }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess
  }

  /// The code object of the running process `pid`.
  nonisolated static func code(of pid: pid_t) -> SecCode? {
    var code: SecCode?
    let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess else { return nil }
    return code
  }

  nonisolated static func parentPID(_ pid: pid_t) -> pid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return pid_t(info.pbi_ppid)
  }

  /// Command-line arguments of a process (same user only), via KERN_PROCARGS2.
  nonisolated static func arguments(_ pid: pid_t) -> [String]? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
      return nil
    }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else {
      return nil
    }
    let argc = Int(buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    var i = MemoryLayout<Int32>.size
    while i < size && buf[i] != 0 { i += 1 }  // executable path
    while i < size && buf[i] == 0 { i += 1 }  // padding
    var args: [String] = []
    while args.count < argc && i < size {
      let start = i
      while i < size && buf[i] != 0 { i += 1 }
      args.append(String(decoding: buf[start..<i], as: UTF8.self))
      i += 1
    }
    return args
  }

  /// Real executable path of a process (works for tools without a bundle, like osascript).
  nonisolated static func executablePath(_ pid: pid_t) -> String? {
    var buf = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let n = proc_pidpath(pid, &buf, UInt32(buf.count))
    return n > 0 ? String(decoding: buf[..<Int(n)], as: UTF8.self) : nil
  }
}
