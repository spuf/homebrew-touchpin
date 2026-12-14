import ApplicationServices
import Foundation

/// Types text into whatever has keyboard focus (needs Accessibility permission).
enum Typer {
    @discardableResult
    static func isTrusted(prompt: Bool) -> Bool {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        return AXIsProcessTrustedWithOptions([key: prompt] as CFDictionary)
    }

    // ANSI number-row key codes, so digits work even in fields that ignore synthetic unicode.
    private static let digitKeyCodes: [Character: CGKeyCode] = [
        "1": 18, "2": 19, "3": 20, "4": 21, "5": 23,
        "6": 22, "7": 26, "8": 28, "9": 25, "0": 29,
    ]

    static func type(_ text: String, pressReturn: Bool) {
        let source = CGEventSource(stateID: .privateState)
        for ch in text {
            let code = digitKeyCodes[ch] ?? 0
            var utf16 = Array(String(ch).utf16)
            for down in [true, false] {
                guard let e = CGEvent(keyboardEventSource: source, virtualKey: code, keyDown: down) else { continue }
                e.flags = []   // ignore any modifiers still held from the hotkey
                e.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: &utf16)
                e.post(tap: .cghidEventTap)
            }
            usleep(10_000)
        }
        if pressReturn {
            usleep(30_000)
            for down in [true, false] {
                let e = CGEvent(keyboardEventSource: source, virtualKey: 36, keyDown: down)
                e?.flags = []
                e?.post(tap: .cghidEventTap)
            }
        }
    }
}
