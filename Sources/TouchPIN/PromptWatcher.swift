import AppKit
import ApplicationServices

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
/// Anything else, including web-page fields, is ignored. ⌃⌥P still types into whatever is focused.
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
    static let safariPrompt = "Enter the PIN to unlock your security key"
    /// OpenSSH (sk-usbhid / ssh-sk-client) wording, for ECDSA-SK and ED25519-SK keys.
    static let sshPrompt = #"^Enter PIN (and confirm user presence )?for (ECDSA|ED25519)-SK key "#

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

        var isSecure: Bool {
            subrole == kAXSecureTextFieldSubrole || role == "AXSecureTextField"
        }

        var isSafariSheet: Bool {
            bundleID == PromptWatcher.safariBundleID && containerRole == kAXSheetRole
        }
        var safariText: String? {
            texts.first { $0.range(of: PromptWatcher.safariPrompt, options: .caseInsensitive) != nil }
        }
        var hasSafariText: Bool { safariText != nil }
        var isOsascriptWindow: Bool {
            executablePath == PromptWatcher.osascriptPath && containerRole == kAXWindowRole
        }
        var sshText: String? {
            texts.first { $0.range(of: PromptWatcher.sshPrompt, options: .regularExpression) != nil }
        }
        var hasSSHText: Bool { sshText != nil }

        /// Web-page fields are never matched, so the PIN can't be typed into a website.
        var rule: Rule? {
            guard isSecure, !inWebContent else { return nil }
            if isSafariSheet && hasSafariText { return .safariSecurityKey }
            if isOsascriptWindow && hasSSHText { return .sshAskpass }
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
            In: \(containerRole ?? "?"), web page \(yn(inWebContent))
            Prompt text: \(prompt)
            Safari rule: Safari sheet \(yn(isSafariSheet)), text \(yn(hasSafariText))
            ssh rule: osascript window \(yn(isOsascriptWindow)), text \(yn(hasSSHText))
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
        if let container {
            texts += AX.labels(container)
            // Breadth-first over the dialog, skipping any embedded web page content.
            var queue = AX.children(container)
            var visited = 0
            while !queue.isEmpty && visited < 400 {
                let node = queue.removeFirst()
                visited += 1
                if AX.string(node, kAXRoleAttribute) == "AXWebArea" { continue }
                texts += AX.labels(node)
                queue += AX.children(node)
            }
        }

        return Inspection(
            role: AX.string(el, kAXRoleAttribute),
            subrole: AX.string(el, kAXSubroleAttribute),
            appName: app?.localizedName ?? "pid \(pid)",
            bundleID: app?.bundleIdentifier,
            executablePath: Self.executablePath(pid),
            inWebContent: inWeb,
            containerRole: containerRole,
            fieldLabels: fieldLabels,
            texts: texts)
    }

    /// Real executable path of a process (works for tools without a bundle, like osascript).
    static func executablePath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        return n > 0 ? String(cString: buf) : nil
    }
}
