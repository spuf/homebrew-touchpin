import ApplicationServices
import Foundation

/// Puts the PIN into one specific field (needs Accessibility permission).
enum Typer {
    @discardableResult
    static func isTrusted(prompt: Bool) -> Bool {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        return AXIsProcessTrustedWithOptions([key: prompt] as CFDictionary)
    }

    enum Outcome { case filledDirectly, typed, focusLost }

    // ANSI number-row key codes, so digits work even in fields that ignore synthetic unicode.
    private static let digitKeyCodes: [Unicode.Scalar: CGKeyCode] = [
        "1": 18, "2": 19, "3": 20, "4": 21, "5": 23,
        "6": 22, "7": 26, "8": 28, "9": 25, "0": 29,
    ]
    private static let returnKeyCode: CGKeyCode = 36

    private static let systemWide: AXUIElement = {
        let e = AXUIElementCreateSystemWide()
        AXUIElementSetMessagingTimeout(e, 0.25)
        return e
    }()

    static func isFocused(_ el: AXUIElement) -> Bool {
        guard let focused = AX.element(systemWide, kAXFocusedUIElementAttribute) else { return false }
        return CFEqual(focused, el)
    }

    /// Fills `el` with the UTF-8 `pin`.
    /// 1. If `direct`, sets the field's value through Accessibility: nothing goes through the
    ///    system-wide keyboard event stream. Checked by the field's character count.
    /// 2. Otherwise (or if that didn't take) types keystrokes, checking before every key that
    ///    `el` still has keyboard focus, and stops as soon as it doesn't.
    static func fill(_ pin: [UInt8], into el: AXUIElement, direct: Bool, pressReturn: Bool) -> Outcome {
        let scalars = decode(pin)
        guard isFocused(el) else { return .focusLost }

        if direct, setValue(scalars, on: el) {
            if pressReturn {
                usleep(30_000)
                guard isFocused(el) else { return .focusLost }
                postKey(returnKeyCode, utf16: [])
            }
            return .filledDirectly
        }

        let source = CGEventSource(stateID: .privateState)
        for scalar in scalars {
            guard isFocused(el) else { return .focusLost }
            postKey(digitKeyCodes[scalar] ?? 0, utf16: Array(scalar.utf16), source: source)
            usleep(10_000)
        }
        if pressReturn {
            usleep(30_000)
            guard isFocused(el) else { return .focusLost }
            postKey(returnKeyCode, utf16: [], source: source)
        }
        return .typed
    }

    private static func setValue(_ scalars: [Unicode.Scalar], on el: AXUIElement) -> Bool {
        var settable: DarwinBoolean = false
        guard AXUIElementIsAttributeSettable(el, kAXValueAttribute as CFString, &settable) == .success,
              settable.boolValue else { return false }
        var view = String.UnicodeScalarView()
        view.append(contentsOf: scalars)
        guard AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, String(view) as CFString) == .success
        else { return false }
        // Secure fields don't reveal their value, but they do report its length.
        let count = AX.attr(el, kAXNumberOfCharactersAttribute) as? Int
        if count == scalars.count { return true }
        // Didn't take: clear whatever is there so the keystroke fallback starts from empty.
        AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString)
        return false
    }

    private static func postKey(_ code: CGKeyCode, utf16: [UInt16], source: CGEventSource? = nil) {
        let source = source ?? CGEventSource(stateID: .privateState)
        var units = utf16
        for down in [true, false] {
            guard let e = CGEvent(keyboardEventSource: source, virtualKey: code, keyDown: down) else { continue }
            e.flags = []   // ignore any modifiers the user is still holding
            if !units.isEmpty { e.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units) }
            e.post(tap: .cghidEventTap)
        }
    }

    /// UTF-8 bytes → scalars, without building an intermediate String.
    private static func decode(_ bytes: [UInt8]) -> [Unicode.Scalar] {
        var out: [Unicode.Scalar] = []
        var it = bytes.makeIterator()
        var decoder = UTF8()
        loop: while true {
            switch decoder.decode(&it) {
            case .scalarValue(let s): out.append(s)
            case .emptyInput, .error: break loop
            }
        }
        return out
    }
}
