import ApplicationServices
import Foundation

enum Typer {
  @discardableResult
  static func isTrusted(prompt: Bool) -> Bool {
    let key = "AXTrustedCheckOptionPrompt"
    return AXIsProcessTrustedWithOptions([key: prompt] as CFDictionary)
  }

  enum Outcome {
    case filled
    case failed(String)
    case focusLost
  }

  private static let returnKeyCode: CGKeyCode = 36

  static func isFocused(_ el: AXUIElement) -> Bool {
    guard let focused = AX.focusedElement() else { return false }
    return CFEqual(focused, el)
  }

  static func fill(_ pin: [UInt8], into el: AXUIElement, pressReturn: Bool) -> Outcome {
    guard var scalars = decode(pin) else { return .failed(invalidPIN) }
    defer { for i in scalars.indices { scalars[i] = " " } }
    guard isFocused(el) else { return .focusLost }
    if let why = setValue(scalars, on: el) { return .failed(why) }
    if pressReturn {
      usleep(30_000)
      guard isFocused(el) else { return .focusLost }
      postKey(returnKeyCode, source: CGEventSource(stateID: .privateState))
    }
    return .filled
  }

  static func type(_ pin: [UInt8], into el: AXUIElement) -> Outcome {
    guard var scalars = decode(pin) else { return .failed(invalidPIN) }
    defer { for i in scalars.indices { scalars[i] = " " } }
    let source = CGEventSource(stateID: .privateState)
    for s in scalars {
      guard isFocused(el) else { return .focusLost }
      var units: [UniChar] = []
      UTF16.encode(s) { units.append($0) }
      postKey(0, source: source) {
        $0.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
      }
      for i in units.indices { units[i] = 0 }
      usleep(8_000)
    }
    return .filled
  }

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
      AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString)
      return "Setting AXValue failed (AXError \(set.rawValue))."
    }

    let length =
      (AX.attr(el, kAXNumberOfCharactersAttribute) as? Int)
      ?? (AX.string(el, kAXValueAttribute)).flatMap { $0.isEmpty ? nil : $0.unicodeScalars.count }
    guard let length else {
      return nil
    }
    let utf16Count = scalars.reduce(0) { $0 + UTF16.width($1) }
    if length == scalars.count || length == utf16Count { return nil }
    AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString)
    return
      "The value was set, but the field then held \(length) characters instead of \(scalars.count)."
  }

  private static func postKey(
    _ code: CGKeyCode, source: CGEventSource?, configure: (CGEvent) -> Void = { _ in }
  ) {
    for down in [true, false] {
      guard let e = CGEvent(keyboardEventSource: source, virtualKey: code, keyDown: down) else {
        continue
      }
      e.flags = []
      configure(e)
      e.post(tap: .cghidEventTap)
    }
  }

  private static let invalidPIN = "The stored PIN is not valid text. Set the PIN again."

  private static func decode(_ bytes: [UInt8]) -> [Unicode.Scalar]? {
    var out: [Unicode.Scalar] = []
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
