import ApplicationServices
import Foundation

/// Puts the PIN into one specific field (needs Accessibility permission).
enum Typer {
  @discardableResult
  static func isTrusted(prompt: Bool) -> Bool {
    // The value of kAXTrustedCheckOptionPrompt, which Swift 6 imports as a mutable global it won't read.
    let key = "AXTrustedCheckOptionPrompt"
    return AXIsProcessTrustedWithOptions([key: prompt] as CFDictionary)
  }

  enum Outcome {
    case filled
    case notSettable(String)
    case focusLost
  }

  private static let returnKeyCode: CGKeyCode = 36

  static func isFocused(_ el: AXUIElement) -> Bool {
    guard let focused = AX.focusedElement() else { return false }
    return CFEqual(focused, el)
  }

  /// Fills `el` with the UTF-8 `pin` by setting the field's value through Accessibility.
  /// The PIN never goes through the system-wide keyboard event stream: if the field doesn't
  /// accept a direct value, nothing is filled. Only the optional Return is sent as a keystroke.
  static func fill(_ pin: [UInt8], into el: AXUIElement, pressReturn: Bool) -> Outcome {
    guard var scalars = decode(pin) else { return .notSettable(invalidPIN) }
    defer { for i in scalars.indices { scalars[i] = " " } }
    guard isFocused(el) else { return .focusLost }
    if let why = setValue(scalars, on: el) { return .notSettable(why) }
    if pressReturn {
      usleep(30_000)
      guard isFocused(el) else { return .focusLost }
      postKey(returnKeyCode)
    }
    return .filled
  }

  /// Types the UTF-8 `pin` into `el` as keystrokes, one character at a time.
  /// Never presses Return. Stops as soon as `el` loses focus (part of the PIN may then be typed).
  static func type(_ pin: [UInt8], into el: AXUIElement) -> Outcome {
    guard var scalars = decode(pin) else { return .notSettable(invalidPIN) }
    defer { for i in scalars.indices { scalars[i] = " " } }
    let source = CGEventSource(stateID: .privateState)
    for s in scalars {
      guard isFocused(el) else { return .focusLost }
      var units: [UniChar] = []
      UTF16.encode(s) { units.append($0) }
      for down in [true, false] {
        guard let e = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: down) else {
          continue
        }
        e.flags = []  // ignore any modifiers the user is still holding
        e.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        e.post(tap: .cghidEventTap)
      }
      for i in units.indices { units[i] = 0 }
      usleep(8_000)
    }
    return .filled
  }

  /// Sets the value and checks it took. Returns nil on success, otherwise why it failed
  /// (no PIN content in the message).
  private static func setValue(_ scalars: [Unicode.Scalar], on el: AXUIElement) -> String? {
    var settable: DarwinBoolean = false
    let check = AXUIElementIsAttributeSettable(el, kAXValueAttribute as CFString, &settable)
    guard check == .success else {
      return "Asking whether AXValue is settable failed (AXError \(check.rawValue))."
    }
    guard settable.boolValue else { return "The field reports AXValue as not settable." }

    var view = String.UnicodeScalarView()
    view.append(contentsOf: scalars)
    let set = AXUIElementSetAttributeValue(
      el, kAXValueAttribute as CFString, String(view) as CFString)
    guard set == .success else {
      // A timeout (e.g. a busy app) can still apply the value later: clear it, best effort,
      // so "Nothing was filled" stays true.
      AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString)
      return "Setting AXValue failed (AXError \(set.rawValue))."
    }

    // Secure fields don't reveal their value, but usually report its length,
    // either as AXNumberOfCharacters or as a string of bullets in AXValue.
    // An empty AXValue only means the field hides it, so it says nothing about the length.
    let length =
      (AX.attr(el, kAXNumberOfCharactersAttribute) as? Int)
      ?? (AX.string(el, kAXValueAttribute)).flatMap { $0.isEmpty ? nil : $0.unicodeScalars.count }
    guard let length else {
      // Can't verify; the value went only into this field, so leave it and let the user see.
      return nil
    }
    // Fields may count Unicode scalars or UTF-16 units (they differ for emoji etc.).
    let utf16Count = scalars.reduce(0) { $0 + UTF16.width($1) }
    if length == scalars.count || length == utf16Count { return nil }
    // Didn't take: clear whatever is there.
    AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString)
    return
      "The value was set, but the field then held \(length) characters instead of \(scalars.count)."
  }

  private static func postKey(_ code: CGKeyCode) {
    let source = CGEventSource(stateID: .privateState)
    for down in [true, false] {
      guard let e = CGEvent(keyboardEventSource: source, virtualKey: code, keyDown: down) else {
        continue
      }
      e.flags = []  // ignore any modifiers the user is still holding
      e.post(tap: .cghidEventTap)
    }
  }

  private static let invalidPIN = "The stored PIN is not valid text. Set the PIN again."

  /// UTF-8 bytes → scalars, without building an intermediate String. Nil if the bytes are not
  /// valid UTF-8 (rather than a silently shortened PIN).
  private static func decode(_ bytes: [UInt8]) -> [Unicode.Scalar]? {
    var out: [Unicode.Scalar] = []
    // Never more scalars than bytes: no reallocation that would free a buffer holding PIN scalars.
    out.reserveCapacity(bytes.count)
    var it = bytes.makeIterator()
    var decoder = UTF8()
    while true {
      switch decoder.decode(&it) {
      case .scalarValue(let s): out.append(s)
      case .emptyInput: return out
      case .error: return nil
      }
    }
  }
}
