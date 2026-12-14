import AppKit
import ApplicationServices
import Security

// MARK: - Small Accessibility helpers

enum AX {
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
        (attr(el, kAXChildrenAttribute) as? [AXUIElement]) ?? []
    }
    /// False only when the element is definitely gone (window closed).
    static func isAlive(_ el: AXUIElement) -> Bool {
        var v: CFTypeRef?
        return AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &v) != .invalidUIElement
    }
    /// Human-readable labels of an element (never reads a secure field's value).
    static func labels(_ el: AXUIElement) -> [String] {
        var out: [String] = []
        for name in [kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute, "AXPlaceholderValue"] {
            if let s = string(el, name), !s.isEmpty { out.append(s) }
        }
        if string(el, kAXRoleAttribute) == kAXStaticTextRole, let s = string(el, kAXValueAttribute), !s.isEmpty {
            out.append(s)
        }
        if let titleEl = element(el, kAXTitleUIElementAttribute), let s = string(titleEl, kAXValueAttribute) {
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
final class PromptWatcher {
    struct Match {
        let element: AXUIElement
        let appName: String
    }

    /// The two prompts auto-detect accepts. Prompts are matched on their English wording.
    enum Rule: String {
        case safariSecurityKey = "Safari security-key PIN sheet"
        case sshAskpass = "ssh-askpass FIDO PIN dialog (osascript)"
    }

    static let safariBundleID = "com.apple.Safari"
    static let osascriptPath = "/usr/bin/osascript"
    /// Must start a label (not appear inside one), so server-supplied text can't embed it.
    static let safariPrompt = #"^\s*Enter the PIN to unlock your security key\b"#
    /// OpenSSH (sk-usbhid / ssh-sk-client) wording, for ECDSA-SK and ED25519-SK keys.
    static let sshPrompt = #"^Enter PIN (and confirm user presence )?for (ECDSA|ED25519)-SK key "#

    /// Code-signing requirements: a bundle ID alone can be claimed by any app.
    static let safariRequirement = #"identifier "com.apple.Safari" and anchor apple"#
    static let osascriptRequirement = #"identifier "com.apple.osascript" and anchor apple"#
    /// OpenSSH programs that run SSH_ASKPASS for a FIDO PIN.
    static let sshParents: Set<String> = ["ssh", "ssh-add", "ssh-agent", "ssh-keygen", "ssh-sk-helper"]

    struct Inspection {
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
        /// Whether the process passed the Apple code-signing check for its rule (nil = not checked).
        let signatureOK: Bool?
        /// For osascript: the script it runs and the process that started it.
        let scriptPath: String?
        let parentPath: String?

        var isSecure: Bool {
            subrole == kAXSecureTextFieldSubrole || role == "AXSecureTextField"
        }

        var isSafariSheet: Bool {
            bundleID == PromptWatcher.safariBundleID && containerRole == kAXSheetRole
        }
        var safariText: String? {
            texts.first { $0.range(of: PromptWatcher.safariPrompt, options: [.regularExpression, .caseInsensitive]) != nil }
        }
        var hasSafariText: Bool { safariText != nil }
        var isOsascriptWindow: Bool {
            executablePath == PromptWatcher.osascriptPath && containerRole == kAXWindowRole
        }
        var sshText: String? {
            texts.first { $0.range(of: PromptWatcher.sshPrompt, options: .regularExpression) != nil }
        }
        var hasSSHText: Bool { sshText != nil }
        /// osascript runs a script named ssh-askpass, started by an OpenSSH program.
        var isFromSSH: Bool {
            guard let scriptPath, let parentPath else { return false }
            return (scriptPath as NSString).lastPathComponent == "ssh-askpass"
                && PromptWatcher.sshParents.contains((parentPath as NSString).lastPathComponent)
        }

        /// Web-page fields are never matched, so the PIN can't be typed into a website.
        var rule: Rule? {
            guard isSecure, !inWebContent, textFieldCount == 1, signatureOK == true else { return nil }
            if isSafariSheet && hasSafariText { return .safariSecurityKey }
            if isOsascriptWindow && hasSSHText && isFromSSH { return .sshAskpass }
            return nil
        }
        var isPinPrompt: Bool { rule != nil }

        /// Only the field itself, plus the one prompt sentence that matched (if any).
        var report: String {
            func yn(_ b: Bool) -> String { b ? "yes" : "no" }
            let labels = fieldLabels.isEmpty ? "none" : fieldLabels.map { "“\($0.prefix(80))”" }.joined(separator: ", ")
            let prompt = (safariText ?? sshText).map { "“\($0.prefix(160))”" } ?? "none of the two known prompts"
            return """
            App: \(appName) (\(bundleID ?? "no bundle id"))
            Executable: \(executablePath ?? "?")
            Field: \(role ?? "?") / \(subrole ?? "-"), label \(labels)
            Secure field: \(yn(isSecure))
            In: \(containerRole ?? "?"), web page \(yn(inWebContent)), text fields \(textFieldCount)
            Apple signature: \(signatureOK.map(yn) ?? "not checked")
            Prompt text: \(prompt)
            Safari rule: Safari sheet \(yn(isSafariSheet)), text \(yn(hasSafariText))
            ssh rule: osascript window \(yn(isOsascriptWindow)), text \(yn(hasSSHText)), \
            script \(scriptPath ?? "-"), started by \(parentPath ?? "-") → \(yn(isFromSSH))
            → Auto-detect would trigger: \(rule.map { "YES — \($0.rawValue)" } ?? "no")
            """
        }
    }

    var onPrompt: ((Match) -> Void)?
    private var timer: Timer?
    private var handled: AXUIElement?
    private let systemWide = AXUIElementCreateSystemWide()
    private static let ownPID = ProcessInfo.processInfo.processIdentifier

    init() {
        AXUIElementSetMessagingTimeout(systemWide, 0.25)
    }

    var isRunning: Bool { timer != nil }

    func start() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in self?.tick() }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        handled = nil
    }

    func focusedElement() -> AXUIElement? {
        AX.element(systemWide, kAXFocusedUIElementAttribute)
    }

    private func tick() {
        guard AXIsProcessTrusted() else { return }
        // Each PIN field triggers once; it is forgotten only when it disappears.
        if let h = handled, !AX.isAlive(h) { handled = nil }
        guard let el = focusedElement() else { return }
        if let h = handled, CFEqual(h, el) { return }
        guard let info = Self.inspect(el), info.isPinPrompt else { return }
        handled = el
        onPrompt?(Match(element: el, appName: info.appName))
    }

    static func inspect(_ el: AXUIElement) -> Inspection? {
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
            if role == kAXSheetRole || role == kAXWindowRole || role == "AXPopover" || role == "AXDialog" {
                container = parent; containerRole = role
                break
            }
            current = parent
        }

        let fieldLabels = AX.labels(el)
        var texts = fieldLabels
        var textFieldCount = 0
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
                if role == kAXTextFieldRole || role == "AXSecureTextField" || role == kAXTextAreaRole {
                    textFieldCount += 1
                }
                texts += AX.labels(node)
                queue += AX.children(node)
            }
        }

        let bundleID = app?.bundleIdentifier
        let exePath = Self.executablePath(pid)

        // Signature and process checks are only worth doing for the two candidate apps.
        var signatureOK: Bool?
        var scriptPath: String?
        var parentPath: String?
        if bundleID == safariBundleID {
            signatureOK = satisfies(pid, requirement: safariRequirement)
        } else if exePath == osascriptPath {
            signatureOK = satisfies(pid, requirement: osascriptRequirement)
            // argv: osascript <script> <prompt…>
            if let args = arguments(pid), args.count >= 2 { scriptPath = args[1] }
            if let ppid = parentPID(pid) { parentPath = executablePath(ppid) }
        }

        return Inspection(
            role: AX.string(el, kAXRoleAttribute),
            subrole: AX.string(el, kAXSubroleAttribute),
            appName: app?.localizedName ?? "pid \(pid)",
            bundleID: bundleID,
            executablePath: exePath,
            inWebContent: inWeb,
            containerRole: containerRole,
            fieldLabels: fieldLabels,
            texts: texts,
            textFieldCount: textFieldCount,
            signatureOK: signatureOK,
            scriptPath: scriptPath,
            parentPath: parentPath)
    }

    /// True if the running process `pid` is validly signed and satisfies `requirement`.
    static func satisfies(_ pid: pid_t, requirement: String) -> Bool {
        var code: SecCode?
        let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { return false }
        var req: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else {
            return false
        }
        return SecCodeCheckValidity(code, [], req) == errSecSuccess
    }

    static func parentPID(_ pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return pid_t(info.pbi_ppid)
    }

    /// Command-line arguments of a process (same user only), via KERN_PROCARGS2.
    static func arguments(_ pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        let argc = Int(buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
        var i = MemoryLayout<Int32>.size
        while i < size && buf[i] != 0 { i += 1 }   // executable path
        while i < size && buf[i] == 0 { i += 1 }   // padding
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
    static func executablePath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : nil
    }
}
