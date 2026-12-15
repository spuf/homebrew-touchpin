import AppKit
import ApplicationServices
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import ServiceManagement

enum Proc {
  static func satisfies(_ pid: pid_t, requirement: String) -> Bool {
    guard let code = code(of: pid) else { return false }
    var req: SecRequirement?
    guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess,
      let req
    else {
      return false
    }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess
  }

  static func code(of pid: pid_t) -> SecCode? {
    var code: SecCode?
    let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess else { return nil }
    return code
  }

  static func parentPID(_ pid: pid_t) -> pid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return pid_t(info.pbi_ppid)
  }

  static func arguments(_ pid: pid_t) -> [String]? {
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
    while i < size && buf[i] != 0 { i += 1 }
    while i < size && buf[i] == 0 { i += 1 }
    var args: [String] = []
    while args.count < argc && i < size {
      let start = i
      while i < size && buf[i] != 0 { i += 1 }
      args.append(String(decoding: buf[start..<i], as: UTF8.self))
      i += 1
    }
    return args
  }

  static func executablePath(_ pid: pid_t) -> String? {
    var buf = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let n = proc_pidpath(pid, &buf, UInt32(buf.count))
    return n > 0 ? String(decoding: buf[..<Int(n)], as: UTF8.self) : nil
  }

  static func posixError() -> POSIXError {
    POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
  }

  static func open(_ path: String, _ flags: Int32, mode: mode_t = 0) throws -> FileHandle {
    let fd = Darwin.open(path, flags, mode)
    guard fd >= 0 else { throw posixError() }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  }

  static func openRegularFile(_ path: String) throws -> (handle: FileHandle, info: stat) {
    let handle = try open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    var st = stat()
    guard fstat(handle.fileDescriptor, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
      throw POSIXError(.EFTYPE)
    }
    return (handle, st)
  }

  static func currentDirectory(_ pid: pid_t) -> String? {
    var info = proc_vnodepathinfo()
    let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
    return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { buf in
      let s = String(decoding: buf.prefix { $0 != 0 }, as: UTF8.self)
      return s.isEmpty ? nil : s
    }
  }
}

struct Program: Codable, Hashable {
  let kind: String
  let path: String
  let hash: String
  let detail: String?

  var shortHash: String {
    guard let colon = hash.firstIndex(of: ":") else { return String(hash.prefix(12)) }
    return hash[..<colon] + ":" + hash[hash.index(after: colon)...].prefix(12)
  }

  var summary: String { shortHash + (detail.map { " (\($0))" } ?? "") }
}

enum Fingerprint {
  enum Probe: Equatable {
    case process(pid: pid_t, kind: String)
    case script(argument: String, pid: pid_t)
  }

  struct Observed {
    let probe: Probe
    let program: Program
  }

  static func observe(_ probe: Probe) -> Observed? {
    compute(probe).map { Observed(probe: probe, program: $0) }
  }

  static func unchanged(_ observed: [Observed]) -> Bool {
    observed.allSatisfy { compute($0.probe) == $0.program }
  }

  static func compute(_ probe: Probe) -> Program? {
    switch probe {
    case .process(let pid, let kind): return ofProcess(pid, kind: kind)
    case .script(let argument, let pid): return ofScript(argument, pid: pid)
    }
  }

  static func ofProcess(_ pid: pid_t, kind: String) -> Program? {
    guard let path = Proc.executablePath(pid) else { return nil }
    if let code = Proc.code(of: pid) {
      switch SecCodeCheckValidity(code, [], nil) {
      case errSecSuccess: return signed(code, path: path, kind: kind)
      case errSecCSUnsigned: break
      default: return nil
      }
    }
    guard let digest = sha256(ofFile: path, maxSize: 512 * 1024 * 1024) else { return nil }
    return Program(kind: kind, path: path, hash: "sha256:" + digest, detail: "unsigned")
  }

  private static func signed(_ code: SecCode, path: String, kind: String) -> Program? {
    var info: CFDictionary?
    let staticCode = unsafeBitCast(code, to: SecStaticCode.self)
    guard
      SecCodeCopySigningInformation(
        staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
      let dict = info as? [String: Any],
      let cdhash = dict[kSecCodeInfoUnique as String] as? Data
    else { return nil }
    return Program(kind: kind, path: path, hash: "cdhash:" + hex(cdhash), detail: detail(dict))
  }

  static func ofScript(_ argument: String, pid: pid_t) -> Program? {
    var path = argument
    if !path.hasPrefix("/") {
      guard let cwd = Proc.currentDirectory(pid) else { return nil }
      path = (cwd as NSString).appendingPathComponent(path)
    }
    guard let real = realpath(path, nil) else { return nil }
    let resolved = String(cString: real)
    free(real)
    guard let digest = sha256(ofFile: resolved, maxSize: 1024 * 1024) else { return nil }
    return Program(kind: "script", path: resolved, hash: "sha256:" + digest, detail: nil)
  }

  private static func detail(_ dict: [String: Any]) -> String? {
    var parts: [String] = []
    if let id = dict[kSecCodeInfoIdentifier as String] as? String { parts.append(id) }
    if let plist = dict[kSecCodeInfoPList as String] as? [String: Any],
      let version = plist["CFBundleShortVersionString"] as? String
    {
      parts.append("version \(version)")
    }
    if dict[kSecCodeInfoTeamIdentifier as String] == nil,
      let flags = dict[kSecCodeInfoFlags as String] as? UInt32,
      SecCodeSignatureFlags(rawValue: flags).contains(.adhoc)
    {
      parts.append("ad-hoc signed")
    }
    return parts.isEmpty ? nil : parts.joined(separator: ", ")
  }

  static func sha256(ofFile path: String, maxSize: Int) -> String? {
    guard let opened = try? Proc.openRegularFile(path), opened.info.st_size <= maxSize else {
      return nil
    }
    var hasher = SHA256()
    while true {
      let chunk: Data?
      do { chunk = try opened.handle.read(upToCount: 1 << 20) } catch { return nil }
      guard let chunk, !chunk.isEmpty else { break }
      hasher.update(data: chunk)
    }
    return hex(Data(hasher.finalize()))
  }

  static func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
  }
}

enum PinVault {
  enum VaultError: LocalizedError {
    case noSecureEnclave, notSet, corrupt, accessControl, changed, invalidLength
    var errorDescription: String? {
      switch self {
      case .invalidLength: return PinVault.lengthRule
      case .noSecureEnclave: return "This Mac has no Secure Enclave / Touch ID."
      case .notSet: return "No PIN stored yet."
      case .corrupt: return "Stored PIN data is unreadable."
      case .accessControl: return "Could not create Touch ID access control."
      case .changed: return "The stored PIN was changed in the meantime."
      }
    }
    var recoverySuggestion: String? { self == .corrupt ? "Set the PIN again." : nil }
  }

  fileprivate struct Blob: Codable, Sendable {
    let version: Int
    let seKey: Data
    let ephemeral: Data
    let sealed: Data
    let trusted: Data?
  }

  struct Session: Sendable {
    let trusted: [Program]
    let trustedUnreadable: Bool
    fileprivate let trustKey: SymmetricKey
    fileprivate let blob: Blob
  }

  static let directory = URL.applicationSupportDirectory.appending(
    path: "TouchPIN", directoryHint: .isDirectory)
  static let file = directory.appending(path: "pin.json")

  static var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

  static let lengthRule = "A FIDO2 PIN is at least 4 characters and at most 63 bytes."

  static func lengthProblem(_ pin: String) -> String? {
    pin.unicodeScalars.count < 4 || pin.utf8.count > 63 ? lengthRule : nil
  }

  static func store(pin: String) throws {
    guard lengthProblem(pin) == nil else { throw VaultError.invalidLength }
    var bytes = Data(pin.utf8)
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    guard SecureEnclave.isAvailable else { throw VaultError.noSecureEnclave }
    var cfError: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        &cfError
      )
    else {
      if let e = cfError?.takeRetainedValue() { throw e as Error }
      throw VaultError.accessControl
    }

    let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let shared = try ephemeral.sharedSecretFromKeyAgreement(with: seKey.publicKey)
    let key = derive(shared, ephemeral: ephemeral.publicKey, se: seKey.publicKey, salt: pinSalt)
    guard let sealed = try AES.GCM.seal(bytes, using: key).combined else {
      throw VaultError.corrupt
    }

    let blob = Blob(
      version: 1,
      seKey: seKey.dataRepresentation,
      ephemeral: ephemeral.publicKey.rawRepresentation,
      sealed: sealed,
      trusted: nil)
    try write(JSONEncoder().encode(blob))
  }

  private static func write(_ data: Data) throws {
    let fm = FileManager.default
    try fm.createDirectory(
      at: directory, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)

    let tmp = directory.appendingPathComponent(".pin.\(UUID().uuidString).tmp")
    let handle = try Proc.open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode: 0o600)
    do {
      try handle.write(contentsOf: data)
      try handle.synchronize()
      try handle.close()
      guard rename(tmp.path, file.path) == 0 else { throw Proc.posixError() }
    } catch {
      unlink(tmp.path)
      throw error
    }
  }

  private static func read() throws -> Data {
    let opened: (handle: FileHandle, info: stat)
    do {
      opened = try Proc.openRegularFile(file.path)
    } catch let e as POSIXError where e.code == .ENOENT {
      throw VaultError.notSet
    } catch {
      throw VaultError.corrupt
    }
    guard opened.info.st_uid == getuid() else { throw VaultError.corrupt }
    return try opened.handle.readToEnd() ?? Data()
  }

  private static func loadBlob() throws -> Blob {
    let blob = try JSONDecoder().decode(Blob.self, from: read())
    guard blob.version == 1 || blob.version == 2 else { throw VaultError.corrupt }
    return blob
  }

  static func unlock(reason: String) async throws -> (pin: [UInt8], session: Session) {
    let blob = try loadBlob()

    let context = LAContext()
    defer { context.invalidate() }
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedCancelTitle = "Cancel"
    context.localizedFallbackTitle = ""
    guard
      try await context.evaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics,
        localizedReason: reason)
    else { throw VaultError.corrupt }

    let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: blob.seKey, authenticationContext: context)
    let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: blob.ephemeral)
    let shared = try seKey.sharedSecretFromKeyAgreement(with: ephemeral)
    let key = derive(shared, ephemeral: ephemeral, se: seKey.publicKey, salt: pinSalt)
    var plain = try AES.GCM.open(AES.GCM.SealedBox(combined: blob.sealed), using: key)
    defer { plain.resetBytes(in: 0..<plain.count) }
    guard !plain.isEmpty else { throw VaultError.corrupt }
    let trustKey = derive(shared, ephemeral: ephemeral, se: seKey.publicKey, salt: trustSalt)
    var trusted: [Program] = []
    var unreadable = false
    if let data = blob.trusted {
      if let box = try? AES.GCM.SealedBox(combined: data),
        let json = try? AES.GCM.open(box, using: trustKey, authenticating: blob.sealed),
        let list = try? JSONDecoder().decode([Program].self, from: json)
      {
        trusted = list
      } else {
        unreadable = true
      }
    }
    let session = Session(
      trusted: trusted, trustedUnreadable: unreadable, trustKey: trustKey, blob: blob)
    return ([UInt8](plain), session)
  }

  static func trust(_ programs: [Program], session: Session) throws {
    let paths = Set(programs.map(\.path))
    try saveTrusted(
      session.trusted.filter { !paths.contains($0.path) } + programs, session: session)
  }

  private static func saveTrusted(_ list: [Program], session: Session) throws {
    let current = try loadBlob()
    guard current.seKey == session.blob.seKey, current.sealed == session.blob.sealed else {
      throw VaultError.changed
    }
    let json = try JSONEncoder().encode(list)
    guard
      let sealed = try AES.GCM.seal(
        json, using: session.trustKey,
        authenticating: session.blob.sealed
      ).combined
    else {
      throw VaultError.corrupt
    }
    let blob = session.blob
    let updated = Blob(
      version: 2, seKey: blob.seKey, ephemeral: blob.ephemeral, sealed: blob.sealed,
      trusted: sealed)
    try write(JSONEncoder().encode(updated))
  }

  static func wipe<T: BitwiseCopyable>(_ bytes: inout [T]) {
    bytes.withUnsafeMutableBytes { buf in
      if let base = buf.baseAddress { _ = memset_s(base, buf.count, 0, buf.count) }
    }
    bytes.removeAll()
  }

  static func remove() throws {
    if isSet { try FileManager.default.removeItem(at: file) }
  }

  private static let pinSalt = "TouchPIN v1"
  private static let trustSalt = "TouchPIN trusted programs v1"

  private static func derive(
    _ shared: SharedSecret,
    ephemeral: P256.KeyAgreement.PublicKey,
    se: P256.KeyAgreement.PublicKey,
    salt: String
  ) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
      using: SHA256.self,
      salt: Data(salt.utf8),
      sharedInfo: ephemeral.rawRepresentation + se.rawRepresentation,
      outputByteCount: 32)
  }
}

extension PinVault.Session {
  func untrusted(_ programs: [Program]) -> [(program: Program, previous: Program?)] {
    let known = Dictionary(trusted.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
    return programs.compactMap { p in known[p.path]?.hash == p.hash ? nil : (p, known[p.path]) }
  }
}

enum AX {
  nonisolated(unsafe) private static let systemWide: AXUIElement = {
    let e = AXUIElementCreateSystemWide()
    AXUIElementSetMessagingTimeout(e, 0.25)
    return e
  }()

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
  private static func asElement(_ v: CFTypeRef) -> AXUIElement? {
    CFGetTypeID(v) == AXUIElementGetTypeID() ? (v as! AXUIElement) : nil
  }
  static func element(_ el: AXUIElement, _ name: String) -> AXUIElement? {
    attr(el, name).flatMap(asElement)
  }
  static func children(_ el: AXUIElement) -> [AXUIElement] {
    (attr(el, kAXChildrenAttribute) as? [CFTypeRef])?.compactMap(asElement) ?? []
  }
  static func isAlive(_ el: AXUIElement) -> Bool {
    var v: CFTypeRef?
    return AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &v) != .invalidUIElement
  }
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
  static func pid(of el: AXUIElement) -> pid_t? {
    var pid: pid_t = 0
    return AXUIElementGetPid(el, &pid) == .success ? pid : nil
  }
  static func app(of el: AXUIElement) -> NSRunningApplication? {
    pid(of: el).flatMap { NSRunningApplication(processIdentifier: $0) }
  }
  static func labels(_ el: AXUIElement, role: String?) -> [String] {
    var out: [String] = []
    for name in [
      kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute, kAXPlaceholderValueAttribute,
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

@MainActor
final class AXFocusObserver {
  let pid: pid_t
  private let observer: AXObserver
  private let onChange: () -> Void
  private var settlePending = false
  private static let settleDelay: TimeInterval = 0.15

  init?(pid: pid_t, element: AXUIElement? = nil, onChange: @escaping () -> Void) {
    var created: AXObserver?
    let callback: AXObserverCallback = { _, _, _, refcon in
      guard let refcon else { return }
      let me = Unmanaged<AXFocusObserver>.fromOpaque(refcon).takeUnretainedValue()
      MainActor.assumeIsolated { me.fire() }
    }
    guard AXObserverCreate(pid, callback, &created) == .success, let created else { return nil }
    self.pid = pid
    self.observer = created
    self.onChange = onChange

    let refcon = Unmanaged.passUnretained(self).toOpaque()
    let app = AXUIElementCreateApplication(pid)
    AXUIElementSetMessagingTimeout(app, 0.25)
    let names = [
      kAXFocusedUIElementChangedNotification, kAXFocusedWindowChangedNotification,
      kAXApplicationActivatedNotification,
    ]
    var added = 0
    for name in names
    where AXObserverAddNotification(created, app, name as CFString, refcon) == .success {
      added += 1
    }
    guard added > 0 else { return nil }
    if let element {
      AXObserverAddNotification(
        created, element, kAXUIElementDestroyedNotification as CFString, refcon)
    }
    CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(created), .defaultMode)
  }

  isolated deinit {
    CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .defaultMode)
  }

  func fire() {
    guard !settlePending else { return }
    onChange()
    settlePending = true
    DispatchQueue.main.asyncAfter(deadline: .now() + Self.settleDelay) { [weak self] in
      guard let self else { return }
      self.settlePending = false
      self.onChange()
    }
  }
}

@MainActor
final class FocusWait {
  private let target: AXUIElement
  private var done: ((Bool) -> Void)?
  private var observer: AXFocusObserver?
  private var timer: Timer?

  init(on target: AXUIElement, timeout: TimeInterval = 2, done: @escaping (Bool) -> Void) {
    self.target = target
    self.done = done
    let t = Timer(timeInterval: timeout, repeats: false) { [weak self] _ in
      MainActor.assumeIsolated { self?.finish(false) }
    }
    RunLoop.main.add(t, forMode: .common)
    timer = t
    if let pid = AX.pid(of: target) {
      observer = AXFocusObserver(pid: pid, element: target) { [weak self] in self?.check() }
    }
    check()
  }

  private func check() {
    if Typer.isFocused(target) {
      finish(true)
    } else if !AX.isAlive(target) {
      finish(false)
    }
  }

  private func finish(_ ok: Bool) {
    guard let done else { return }
    self.done = nil
    timer?.invalidate()
    timer = nil
    observer = nil
    guard ok else { return done(false) }
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { done(true) }
  }
}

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
    withScalars(pin) { scalars in
      guard isFocused(el) else { return .focusLost }
      if let why = setValue(scalars, on: el) { return .failed(why) }
      if pressReturn {
        usleep(30_000)
        guard isFocused(el) else { return .focusLost }
        postKey(returnKeyCode, source: CGEventSource(stateID: .privateState))
      }
      return .filled
    }
  }

  static func type(_ pin: [UInt8], into el: AXUIElement) -> Outcome {
    withScalars(pin) { scalars in
      let source = CGEventSource(stateID: .privateState)
      for s in scalars {
        guard isFocused(el) else { return .focusLost }
        var units: [UniChar] = []
        UTF16.encode(s) { units.append($0) }
        postKey(0, source: source) {
          $0.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        }
        PinVault.wipe(&units)
        usleep(8_000)
      }
      return .filled
    }
  }

  private static func withScalars(
    _ pin: [UInt8], _ body: ([Unicode.Scalar]) -> Outcome
  ) -> Outcome {
    guard var scalars = decode(pin) else { return .failed(invalidPIN) }
    defer { PinVault.wipe(&scalars) }
    return body(scalars)
  }

  private static func setValue(_ scalars: [Unicode.Scalar], on el: AXUIElement) -> String? {
    var settable: DarwinBoolean = false
    let check = AXUIElementIsAttributeSettable(el, kAXValueAttribute as CFString, &settable)
    guard check == .success else {
      return "Asking whether AXValue is settable failed (AXError \(check.rawValue))."
    }
    guard settable.boolValue else { return "The field reports AXValue as not settable." }

    func clear() { AXUIElementSetAttributeValue(el, kAXValueAttribute as CFString, "" as CFString) }
    var view = String.UnicodeScalarView()
    view.append(contentsOf: scalars)
    let set = AXUIElementSetAttributeValue(
      el, kAXValueAttribute as CFString, String(view) as CFString)
    guard set == .success else {
      clear()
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
    clear()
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

@MainActor
final class PromptWatcher {
  struct Rule: Sendable {
    enum App: Sendable {
      case bundleID(String)
      case executable(String)
    }

    let name: String
    let app: App
    let requirement: String
    let container: String
    let prompt: String
    let promptOptions: String.CompareOptions
    let askpass: Bool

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

  nonisolated static func candidate(bundleID: String?, executablePath: String?) -> Rule? {
    rules.first { $0.matches(bundleID: bundleID, executablePath: executablePath) }
  }

  nonisolated static func candidate(pid: pid_t) -> Rule? {
    candidate(
      bundleID: NSRunningApplication(processIdentifier: pid)?.bundleIdentifier,
      executablePath: Proc.executablePath(pid))
  }

  private nonisolated static let sshParentPattern =
    #"^(?:/usr/(?:bin|libexec)"#
    + #"|/opt/homebrew/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/usr/local/(?:bin|libexec|Cellar/openssh/[^/]+/(?:bin|libexec))"#
    + #"|/opt/local/(?:bin|libexec))"#
    + #"/(?:ssh|ssh-add|ssh-agent|ssh-keygen|ssh-sk-helper)\z"#

  nonisolated static func isSSHAskpass(script: String?, parent: String?) -> Bool {
    guard let script, let parent else { return false }
    return (script as NSString).lastPathComponent == "ssh-askpass"
      && parent.range(of: sshParentPattern, options: .regularExpression) != nil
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
    let textFieldCount: Int
    let dialogScanComplete: Bool
    let signatureOK: Bool?
    let scriptPath: String?
    let parentPath: String?
    let programs: [Fingerprint.Observed]
    let promptText: String?

    var isSecure: Bool { AX.isSecureField(role: role, subrole: subrole) }

    var isFromSSH: Bool { PromptWatcher.isSSHAskpass(script: scriptPath, parent: parentPath) }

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

  var onPrompt: ((AXUIElement, Inspection) -> Void)?
  var isPaused = false
  private var running = false
  private var activation: NSObjectProtocol?
  private var focusObserver: AXFocusObserver?
  private var fallback: Timer?
  private var handled: [AXUIElement] = []
  private var rejected: (element: AXUIElement, at: Date)?
  private var lastFill: (source: pid_t, at: Date)?
  private static let recheckInterval: TimeInterval = 2
  private static let repromptWindow: TimeInterval = 60
  private static let ownPID = ProcessInfo.processInfo.processIdentifier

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
    addHandled(el)
    if let r = rejected, CFEqual(r.element, el) { rejected = nil }
  }

  func recordFill(from source: pid_t) { lastFill = (source, Date()) }
  func forgetFills() { lastFill = nil }
  func filledRecently(_ source: pid_t) -> Bool {
    guard let last = lastFill, last.source == source else { return false }
    return Date().timeIntervalSince(last.at) < Self.repromptWindow
  }

  private func addHandled(_ el: AXUIElement) {
    handled.removeAll { CFEqual($0, el) || !AX.isAlive($0) }
    handled.append(el)
  }

  private func tick() {
    guard !isPaused, Typer.isTrusted(prompt: false) else { return }
    guard let el = AX.focusedElement() else { return }
    if handled.contains(where: { CFEqual($0, el) && AX.isAlive($0) }) { return }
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
    onPrompt?(el, info)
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
      let maxNodes = 400
      var queue: [AXUIElement] = []
      func enqueue(_ children: [AXUIElement]) {
        let room = maxNodes - queue.count
        if children.count > room { scanComplete = false }
        queue += children.prefix(room)
      }
      enqueue(AX.children(container))
      var head = 0
      while head < queue.count {
        if stopEarly && !scanComplete { return nil }
        let node = queue[head]
        head += 1
        let role = AX.string(node, kAXRoleAttribute)
        if role == "AXWebArea" { continue }
        if role == kAXTextFieldRole || role == AX.secureTextFieldRole || role == kAXTextAreaRole {
          textFieldCount += 1
          if stopEarly && textFieldCount > 1 { return nil }
        }
        texts += AX.labels(node, role: role)
        if scanComplete { enqueue(AX.children(node)) }
      }
    }
    if stopEarly && (textFieldCount != 1 || !scanComplete) { return nil }
    let promptText = candidate.flatMap { r in texts.first(where: r.matchesPrompt) }
    if stopEarly && promptText == nil { return nil }

    var signatureOK: Bool?
    var scriptPath: String?
    var parentPath: String?
    var ppid: pid_t?
    var probes: [Fingerprint.Probe] = []
    if let candidate {
      if candidate.askpass {
        if let args = Proc.arguments(pid), args.count >= 2,
          (args[0] as NSString).lastPathComponent == "osascript"
        {
          scriptPath = args[1]
        }
        ppid = Proc.parentPID(pid)
        parentPath = ppid.flatMap(Proc.executablePath)
        if stopEarly && !isSSHAskpass(script: scriptPath, parent: parentPath) { return nil }
      }
      signatureOK = Proc.satisfies(pid, requirement: candidate.requirement)
      probes = [.process(pid: pid, kind: "app")]
      if candidate.askpass {
        if let ppid { probes.append(.process(pid: ppid, kind: "ssh")) }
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
      textFieldCount: textFieldCount,
      dialogScanComplete: scanComplete,
      signatureOK: signatureOK,
      scriptPath: scriptPath,
      parentPath: parentPath,
      programs: programs,
      promptText: promptText)
  }
}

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
  private var focusWait: FocusWait?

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

    watcher.onPrompt = { [weak self] el, info in self?.autoFill(el, info) }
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

  @objc func typePIN() {
    guard let el = AX.focusedElement(), let info = PromptWatcher.inspect(el) else {
      showAlert(
        "No field to fill", "Click into the PIN field first, then choose Type PIN from the menu.")
      return
    }

    if info.isPinPrompt {
      guard okToFill(info) else { return }
      watcher.markHandled(el)
      unlockAndType(appName: info.appName, target: el, reactivate: true, prompt: info)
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
    unlockAndType(appName: info.appName, target: el, reactivate: true, prompt: nil)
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

  private func canUnlock() -> Bool {
    guard !busy else { return false }
    guard PinVault.isSet else {
      setPIN()
      return false
    }
    return true
  }

  private func unlock(reason: String) async -> (pin: [UInt8], session: PinVault.Session)? {
    do {
      return try await PinVault.unlock(reason: reason)
    } catch {
      busy = false
      report(error)
      return nil
    }
  }

  private func autoFill(_ el: AXUIElement, _ info: PromptWatcher.Inspection) {
    let askedAgain = watcher.filledRecently(info.source)
    guard okToFill(info) else { return }
    unlockAndType(appName: info.appName, target: el, reactivate: askedAgain, prompt: info)
  }

  private func okToFill(_ info: PromptWatcher.Inspection) -> Bool {
    !watcher.filledRecently(info.source) || confirmFillAgain(info.appName)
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
    appName: String, target: AXUIElement, reactivate: Bool, prompt: PromptWatcher.Inspection?
  ) {
    guard canUnlock() else { return }
    guard Typer.isTrusted(prompt: true) else { return }
    busy = true
    let reason = "type your security key PIN into \(appName)"
    Task { [weak self] in
      guard let self, case (var pin, let session)? = await self.unlock(reason: reason) else {
        return
      }
      var reactivate = reactivate
      if let prompt {
        switch self.approve(prompt.programs, session: session) {
        case .trusted: break
        case .approved: reactivate = true
        case .declined:
          PinVault.wipe(&pin)
          self.busy = false
          return
        }
      }
      if reactivate { AX.app(of: target)?.activate(options: []) }
      let ret = self.pressReturn
      self.focusWait = FocusWait(on: target) { [weak self] ok in
        guard let self else { return }
        self.focusWait = nil
        let outcome: Typer.Outcome
        if !ok {
          outcome = .focusLost
        } else if let prompt {
          outcome =
            Fingerprint.unchanged(prompt.programs)
            ? Typer.fill(pin, into: target, pressReturn: ret)
            : .failed("A program behind the prompt changed after it was checked.")
        } else {
          outcome = Typer.type(pin, into: target)
        }
        PinVault.wipe(&pin)
        self.busy = false
        switch outcome {
        case .filled: if let prompt { self.watcher.recordFill(from: prompt.source) }
        case .focusLost: NSSound.beep()
        case .failed(let why):
          self.showAlert("Could not fill the PIN", why + "\n\n" + Self.nothingFilled)
        }
      }
    }
  }

  private enum Approval { case trusted, approved, declined }

  private func approve(_ programs: [Fingerprint.Observed], session: PinVault.Session) -> Approval {
    let pending = session.untrusted(programs.map(\.program))
    guard !pending.isEmpty else { return .trusted }

    var text = pending.map { p, old -> String in
      var lines = [p.path]
      if let old {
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

    do {
      try PinVault.trust(pending.map(\.program), session: session)
    } catch {
      showAlert("Could not save the trusted programs", error: error, hint: Self.nothingFilled)
      return .declined
    }
    return .approved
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
    let alert = makeAlert(
      PinVault.isSet ? "Change stored PIN" : "Store your YubiKey PIN", intro,
      buttons: ["Save", "Cancel"])
    alert.accessoryView = box
    alert.window.initialFirstResponder = first

    var pin = ""
    while true {
      guard alert.runModal() == .alertFirstButtonReturn else { return }
      pin = first.stringValue
      let problem =
        pin != second.stringValue
        ? "The PINs don’t match."
        : PinVault.lengthProblem(pin)
      guard let problem else { break }
      alert.informativeText = problem + "\n\n" + intro
    }
    do {
      try PinVault.store(pin: pin)
      watcher.forgetFills()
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
      watcher.forgetFills()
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

  private func makeAlert(_ title: String, _ text: String, buttons: [String] = []) -> NSAlert {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = text
    for b in buttons { a.addButton(withTitle: b) }
    NSApp.activate(ignoringOtherApps: true)
    return a
  }

  private func confirm(_ title: String, _ text: String, action: String) -> Bool {
    makeAlert(title, text, buttons: ["Cancel", action]).runModal() == .alertSecondButtonReturn
  }

  private static let nothingFilled = "Nothing was filled."

  private func showAlert(_ title: String, error: Error, hint: String? = nil) {
    let suggestion = (error as? LocalizedError)?.recoverySuggestion
    showAlert(
      title,
      [error.localizedDescription, suggestion, hint].compactMap { $0 }.joined(separator: "\n\n"))
  }

  private func showAlert(_ title: String, _ text: String) {
    makeAlert(title, text).runModal()
  }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
