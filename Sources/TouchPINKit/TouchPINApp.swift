import AppKit
import ApplicationServices
import Carbon
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import ServiceManagement

enum Proc {
  static func satisfies(_ pid: pid_t, requirement: String) -> Bool {
    guard let code = code(of: pid), let req = parse(requirement) else { return false }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess
  }

  static func parse(_ requirement: String) -> SecRequirement? {
    var req: SecRequirement?
    SecRequirementCreateWithString(requirement as CFString, [], &req)
    return req
  }

  /// Nil for ad-hoc signatures: theirs would break on every update.
  static func requirement(of pid: pid_t) -> String? {
    var req: SecRequirement?
    var text: CFString?
    guard let code = code(of: pid), SecCodeCheckValidity(code, [], nil) == errSecSuccess,
      let info = signingInfo(code), !isAdHoc(info),
      SecCodeCopyDesignatedRequirement(staticCode(code), [], &req) == errSecSuccess, let req,
      SecRequirementCopyString(req, [], &text) == errSecSuccess
    else { return nil }
    return text as String?
  }

  static func signingInfo(_ code: SecCode) -> [String: Any]? {
    var info: CFDictionary?
    SecCodeCopySigningInformation(
      staticCode(code), SecCSFlags(rawValue: kSecCSSigningInformation), &info)
    return info as? [String: Any]
  }

  static func isAdHoc(_ info: [String: Any]) -> Bool {
    guard let flags = info[kSecCodeInfoFlags as String] as? UInt32 else { return true }
    return SecCodeSignatureFlags(rawValue: flags).contains(.adhoc)
  }

  private static func staticCode(_ code: SecCode) -> SecStaticCode {
    unsafeBitCast(code, to: SecStaticCode.self)
  }

  static func code(of pid: pid_t) -> SecCode? {
    var code: SecCode?
    let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess else { return nil }
    return code
  }

  private static func bsdInfo(_ pid: pid_t) -> proc_bsdinfo? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return info
  }

  static func parentPID(_ pid: pid_t) -> pid_t? { bsdInfo(pid).map { pid_t($0.pbi_ppid) } }

  /// In nanoseconds, rounded up: the kernel reports microseconds.
  static func startTime(_ pid: pid_t) -> Int? {
    bsdInfo(pid).map {
      (Int($0.pbi_start_tvsec) * 1_000_000 + Int($0.pbi_start_tvusec) + 1) * 1000
    }
  }

  static func arguments(_ pid: pid_t) -> (args: [String], env: [String])? {
    var mib = [CTL_KERN, KERN_PROCARGS2, pid]
    var size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0 else { return nil }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > 4 else { return nil }
    // The argument count, the path, zeros, the arguments, the environment, an empty string.
    let argc = Int(buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    let strings = buf[4..<size].drop { $0 != 0 }.drop { $0 == 0 }
      .split(separator: 0, omittingEmptySubsequences: false)
      .map { String(decoding: $0, as: UTF8.self) }
    return (Array(strings.prefix(argc)), Array(strings.dropFirst(argc).prefix { !$0.isEmpty }))
  }

  static func exePath(_ pid: pid_t) -> String? {
    var buf = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let n = proc_pidpath(pid, &buf, UInt32(buf.count))
    return n > 0 ? String(decoding: buf[..<Int(n)], as: UTF8.self) : nil
  }

  static func posixError() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

  static func open(_ path: String, _ flags: Int32, mode: mode_t = 0) throws -> FileHandle {
    let fd = Darwin.open(path, flags, mode)
    guard fd >= 0 else { throw posixError() }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  }

  static func openFile(_ path: String) throws -> (handle: FileHandle, info: stat) {
    let handle = try open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    var st = stat()
    guard fstat(handle.fileDescriptor, &st) == 0, st.st_mode & S_IFMT == S_IFREG else {
      throw POSIXError(.EFTYPE)
    }
    return (handle, st)
  }

  /// Resolves symbolic links; nil if one was made or changed after `limit`.
  static func resolve(_ path: String, before limit: Int) -> String? {
    var pending = path.split(separator: "/").map(String.init)
    var resolved: [String] = []
    var links = 0
    while !pending.isEmpty {
      let component = pending.removeFirst()
      if component == "." { continue }
      if component == ".." {
        _ = resolved.popLast()
        continue
      }
      resolved.append(component)
      let current = "/" + resolved.joined(separator: "/")
      var st = stat()
      guard lstat(current, &st) == 0 else { return nil }
      guard st.st_mode & S_IFMT == S_IFLNK else { continue }
      links += 1
      guard links <= 32, st.changed <= limit,
        let target = try? FileManager.default.destinationOfSymbolicLink(atPath: current)
      else { return nil }
      if target.hasPrefix("/") { resolved = [] } else { resolved.removeLast() }
      pending = target.split(separator: "/").map(String.init) + pending
    }
    return "/" + resolved.joined(separator: "/")
  }

  static func cwd(_ pid: pid_t) -> String? {
    var info = proc_vnodepathinfo()
    let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
    return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { buf in
      let s = String(decoding: buf.prefix { $0 != 0 }, as: UTF8.self)
      return s.isEmpty ? nil : s
    }
  }
}

extension stat {
  /// In nanoseconds, like `Proc.startTime`.
  var changed: Int { st_ctimespec.tv_sec * 1_000_000_000 + st_ctimespec.tv_nsec }
}

enum PrivateFile {
  static let directory = URL.applicationSupportDirectory.appending(
    path: "TouchPIN", directoryHint: .isDirectory)

  static func write(_ data: Data, to file: URL) throws {
    let directory = file.deletingLastPathComponent()
    let fm = FileManager.default
    try fm.createDirectory(at: directory, withIntermediateDirectories: true)
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)

    let tmp = directory.appending(path: ".\(UUID().uuidString).tmp").path
    let handle = try Proc.open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode: 0o600)
    defer { unlink(tmp) }
    try handle.write(contentsOf: data)
    try handle.synchronize()
    guard rename(tmp, file.path) == 0 else { throw Proc.posixError() }
  }

  static func read(_ file: URL) throws -> Data? {
    do {
      let (handle, info) = try Proc.openFile(file.path)
      guard info.st_uid == getuid() else { throw POSIXError(.EPERM) }
      return try handle.readToEnd() ?? Data()
    } catch POSIXError.ENOENT {
      return nil
    }
  }
}

struct Program: Codable, Hashable {
  let kind: String
  let path: String
  let hash: String
  let detail: String?

  var ruleID: UUID? {
    path.hasPrefix("rule:") ? UUID(uuidString: String(path.dropFirst(5))) : nil
  }

  /// A cdhash is SHA-256 cut to 160 bits.
  var summary: String {
    hash.prefix(19).replacing("cdhash:", with: "cdhash-sha256/160:")
      + (detail.map { " (\($0))" } ?? "")
  }
}

enum Fingerprint {
  enum Probe {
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
    guard let path = Proc.exePath(pid) else { return nil }
    if let code = Proc.code(of: pid) {
      let status = SecCodeCheckValidity(code, [], nil)
      if status == errSecSuccess {
        guard let info = Proc.signingInfo(code),
          let cdhash = info[kSecCodeInfoUnique as String] as? Data
        else { return nil }
        return Program(kind: kind, path: path, hash: "cdhash:" + hex(cdhash), detail: detail(info))
      }
      guard status == errSecCSUnsigned else { return nil }
    }
    guard let started = Proc.startTime(pid),
      let digest = sha256(path, max: 512 * 1024 * 1024, before: started)
    else { return nil }
    return Program(kind: kind, path: path, hash: "sha256:" + digest, detail: "unsigned")
  }

  /// Nil if a link changed after the program started: it may have read another file through it.
  static func resolveScript(_ argument: String, pid: pid_t) -> String? {
    var path = argument
    if !path.hasPrefix("/") {
      guard let cwd = Proc.cwd(pid) else { return nil }
      path = (cwd as NSString).appendingPathComponent(path)
    }
    guard let started = Proc.startTime(pid), let linked = Proc.resolve(path, before: started),
      let real = realpath(linked, nil)
    else { return nil }
    defer { free(real) }
    return String(cString: real)
  }

  /// Nil if the script changed after the program started: it may have run another version.
  static func ofScript(_ argument: String, pid: pid_t) -> Program? {
    guard let resolved = resolveScript(argument, pid: pid), let started = Proc.startTime(pid),
      let digest = sha256(resolved, max: 1024 * 1024, before: started)
    else { return nil }
    return Program(kind: "script", path: resolved, hash: "sha256:" + digest, detail: nil)
  }

  private static func detail(_ info: [String: Any]) -> String {
    let plist = info[kSecCodeInfoPList as String] as? [String: Any]
    return [
      info[kSecCodeInfoIdentifier as String] as? String,
      (plist?["CFBundleShortVersionString"] as? String).map { "version \($0)" },
      Proc.isAdHoc(info) ? "ad-hoc signed" : nil,
    ].compactMap { $0 }.joined(separator: ", ")
  }

  static func sha256(_ path: String, max: Int, before limit: Int) -> String? {
    guard let (handle, info) = try? Proc.openFile(path), info.st_size <= max, info.changed <= limit
    else { return nil }
    var hasher = SHA256()
    do {
      while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
        hasher.update(data: chunk)
      }
    } catch { return nil }
    return hex(hasher.finalize())
  }

  static func hex(_ bytes: some Sequence<UInt8>) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
  }
}

enum PinVault {
  enum VaultError: String, LocalizedError {
    case notSet = "No PIN stored yet."
    case corrupt = "Stored PIN data is unreadable. Set the PIN again."
    case changed = "The stored PIN was changed in the meantime."
    case invalidLength = "A PIN is at least 4 characters and at most 63 bytes."
    case replaced =
      "The stored PIN data was replaced or restored from an older copy. Set the PIN again."
    var errorDescription: String? { rawValue }
  }

  /// HPKE (RFC 9180) to P-256 with an ML-KEM-1024 pre-shared key: safe unless both are broken.
  struct Blob: Codable, Equatable, Sendable {
    let ephemeral: Data
    let kemCiphertext: Data
    let sealed: Data
    var trusted: [Program] = []

    /// Names the keychain item, so no other app can create it first.
    var id: String { Fingerprint.hex(SHA256.hash(data: ephemeral + kemCiphertext + sealed)) }

    func approvals() throws -> Data {
      let encoder = JSONEncoder()
      encoder.outputFormatting = .sortedKeys
      return Data(SHA256.hash(data: try encoder.encode(trusted)))
    }
  }

  struct Session: Sendable {
    let trusted: [Program]
    let unreadable: Bool
    let blob: Blob
    let record: VaultGuard.Record
  }

  /// Variable only for tests.
  nonisolated(unsafe) static var file = PrivateFile.directory.appending(path: "pin.json")

  static var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

  static func lengthProblem(_ pin: String) -> String? {
    pin.unicodeScalars.count < 4 || pin.utf8.count > 63 ? VaultError.invalidLength.rawValue : nil
  }

  static func store(pin: String) throws {
    guard lengthProblem(pin) == nil else { throw VaultError.invalidLength }
    var bytes = Data(pin.utf8)
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    var error: Unmanaged<CFError>?
    guard
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet],
        &error)
    else { throw error!.takeRetainedValue() }

    let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
    let blob = try seal(bytes, ecPublic: ecKey.publicKey, kemPublic: kemKey.publicKey)
    // The old PIN works until the file is replaced.
    try save([], blob, ecKey: ecKey.dataRepresentation, kemKey: kemKey.dataRepresentation)
    try VaultGuard.store.erase(except: blob.id)
  }

  private static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
  private static let info = Data("TouchPIN v6".utf8)

  private static let paddedCount = 64

  /// A length byte, the PIN, then zeros: hides the length.
  static func pad(_ pin: Data) throws -> Data {
    guard pin.count < paddedCount else { throw VaultError.invalidLength }
    var padded = Data(count: paddedCount)
    padded[0] = UInt8(pin.count)
    padded.replaceSubrange(1..<1 + pin.count, with: pin)
    return padded
  }

  static func unpad(_ padded: Data) throws -> Data {
    guard padded.count == paddedCount, let count = padded.first,
      (1..<paddedCount).contains(Int(count))
    else { throw VaultError.corrupt }
    return Data(padded.dropFirst().prefix(Int(count)))
  }

  static func seal(
    _ pin: Data, ecPublic: P256.KeyAgreement.PublicKey, kemPublic: MLKEM1024.PublicKey
  ) throws -> Blob {
    let kem = try kemPublic.encapsulate()
    var sender = try HPKE.Sender(
      recipientKey: ecPublic, ciphersuite: suite, info: info,
      presharedKey: kem.sharedSecret, presharedKeyIdentifier: kem.encapsulated)
    var padded = try pad(pin)
    defer { padded.resetBytes(in: 0..<padded.count) }
    return Blob(
      ephemeral: sender.encapsulatedKey, kemCiphertext: kem.encapsulated,
      sealed: try sender.seal(padded))
  }

  static func open(
    _ blob: Blob, ecKey: some HPKEDiffieHellmanPrivateKey, kemKey: some KEMPrivateKey
  ) throws -> Data {
    var recipient = try HPKE.Recipient(
      privateKey: ecKey, ciphersuite: suite, info: info, encapsulatedKey: blob.ephemeral,
      presharedKey: kemKey.decapsulate(blob.kemCiphertext),
      presharedKeyIdentifier: blob.kemCiphertext)
    var padded = try recipient.open(blob.sealed)
    defer { padded.resetBytes(in: 0..<padded.count) }
    return try unpad(padded)
  }

  static func loadBlob() throws -> Blob {
    let data: Data?
    do { data = try PrivateFile.read(file) } catch { throw VaultError.corrupt }
    guard let data else { throw VaultError.notSet }
    guard let blob = try? JSONDecoder().decode(Blob.self, from: data) else {
      throw VaultError.corrupt
    }
    return blob
  }

  static func load() throws -> Session {
    let blob = try loadBlob()
    guard let record = try VaultGuard.load(blob.id) else { throw VaultError.replaced }
    let current = try blob.approvals() == record.approvals
    return Session(
      trusted: current ? blob.trusted : [], unreadable: !current, blob: blob, record: record)
  }

  static func unlock(reason: String) async throws -> (pin: [UInt8], session: Session) {
    let session = try load()
    let context = LAContext()
    defer { context.invalidate() }
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedCancelTitle = "Cancel"
    context.localizedFallbackTitle = ""
    guard
      try await context.evaluatePolicy(
        .deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    else { throw VaultError.corrupt }

    let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: session.record.ecKey, authenticationContext: context)
    let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(
      dataRepresentation: session.record.kemKey, authenticationContext: context)
    var plain = try open(session.blob, ecKey: ecKey, kemKey: kemKey)
    defer { plain.resetBytes(in: 0..<plain.count) }
    return ([UInt8](plain), session)
  }

  /// Replaces entries for the same paths; drops rules that aren't in `knownRules`.
  static func trust(_ programs: [Program], session: Session, knownRules: Set<UUID>) throws {
    guard try loadBlob() == session.blob, try VaultGuard.load(session.blob.id) == session.record
    else { throw VaultError.changed }

    let paths = Set(programs.map(\.path))
    let kept = session.trusted.filter { p in
      !paths.contains(p.path) && p.ruleID.map(knownRules.contains) ?? true
    }
    try save(
      kept + programs, session.blob, ecKey: session.record.ecKey, kemKey: session.record.kemKey)
  }

  static func revoke(_ rule: UUID) throws {
    do {
      let session = try load()
      let kept = session.trusted.filter { $0.ruleID != rule }
      guard session.unreadable || kept != session.trusted else { return }
      try save(kept, session.blob, ecKey: session.record.ecKey, kemKey: session.record.kemKey)
    } catch is VaultError {
      // Unusable, but the right file may come back with its approvals.
      try VaultGuard.store.erase(except: nil)
    }
  }

  /// If only the keychain is updated, the approvals don't match and reset.
  private static func save(_ trusted: [Program], _ blob: Blob, ecKey: Data, kemKey: Data) throws {
    var blob = blob
    blob.trusted = trusted
    let record = VaultGuard.Record(approvals: try blob.approvals(), ecKey: ecKey, kemKey: kemKey)
    try VaultGuard.store.save(record.data, as: blob.id)
    try PrivateFile.write(JSONEncoder().encode(blob), to: file)
  }

  static func wipe<T: BitwiseCopyable>(_ bytes: inout [T]) {
    bytes.withUnsafeMutableBytes { buf in
      if let base = buf.baseAddress { _ = memset_s(base, buf.count, 0, buf.count) }
    }
    bytes.removeAll()
  }

  static func remove() throws {
    if isSet { try FileManager.default.removeItem(at: file) }
    try VaultGuard.store.erase(except: nil)
  }
}

extension PinVault.Session {
  func untrusted(_ programs: [Program]) -> [(program: Program, previous: Program?)] {
    let known = Dictionary(trusted.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
    return programs.compactMap { p in known[p.path]?.hash == p.hash ? nil : (p, known[p.path]) }
  }
}

/// The keychain item. Other apps can't read it, so they can neither use the keys with their own
/// Touch ID prompt nor forge approvals. They can overwrite it, which only makes the PIN unusable.
enum VaultGuard {
  struct Record: Equatable, Sendable {
    /// The current `Blob.approvals()`, so older or edited ones are noticed.
    let approvals: Data
    /// Usable only by this Mac's Secure Enclave, after Touch ID.
    let ecKey: Data
    let kemKey: Data

    /// The hash, the length of `ecKey` in two bytes, then both keys.
    var data: Data {
      approvals + withUnsafeBytes(of: UInt16(ecKey.count).bigEndian) { Data($0) } + ecKey + kemKey
    }
  }

  /// Variable only for tests.
  nonisolated(unsafe) static var store: any GuardStore = KeychainGuardStore()

  static func load(_ id: String) throws -> Record? {
    guard let data = try store.load(id).map({ [UInt8]($0) }), data.count > 34 else { return nil }
    let end = 34 + Int(data[32]) << 8 + Int(data[33])
    guard end < data.count else { return nil }
    return Record(
      approvals: Data(data[..<32]), ecKey: Data(data[34..<end]), kemKey: Data(data[end...]))
  }
}

protocol GuardStore: Sendable {
  func load(_ id: String) throws -> Data?
  func save(_ data: Data, as id: String) throws
  func erase(except id: String?) throws
}

struct KeychainGuardStore: GuardStore {
  private func query(_ id: String?) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "local.touchpin",
    ]
    q[kSecAttrAccount as String] = id
    return q
  }

  func load(_ id: String) throws -> Data? {
    var q = query(id)
    q[kSecReturnData as String] = true
    return try find(q) as? Data
  }

  func save(_ data: Data, as id: String) throws {
    let status = SecItemUpdate(
      query(id) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    guard status == errSecItemNotFound else { return try check(status) }
    var q = query(id)
    q[kSecValueData as String] = data
    q[kSecAttrLabel as String] = "TouchPIN"
    try check(SecItemAdd(q as CFDictionary, nil))
  }

  func erase(except id: String?) throws {
    var q = query(nil)
    q[kSecReturnAttributes as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitAll
    for item in try find(q) as? [[String: Any]] ?? [] {
      guard let account = item[kSecAttrAccount as String] as? String, account != id else {
        continue
      }
      let status = SecItemDelete(query(account) as CFDictionary)
      if status == errSecInvalidOwnerEdit {
        // Only the build that created an item can delete it. Empty data would be ignored.
        try save(Data(count: 1), as: account)
      } else if status != errSecItemNotFound {
        try check(status)
      }
    }
  }

  private func find(_ query: [String: Any]) throws -> CFTypeRef? {
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    try check(status)
    return result
  }

  private func check(_ status: OSStatus) throws {
    guard status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
  }
}

enum AX {
  static let timeout: Float = 0.25

  nonisolated(unsafe) private static let systemWide: AXUIElement = {
    let e = AXUIElementCreateSystemWide()
    AXUIElementSetMessagingTimeout(e, timeout)
    return e
  }()

  static func focused() -> AXUIElement? { element(systemWide, kAXFocusedUIElementAttribute) }

  static func attr(_ el: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    return AXUIElementCopyAttributeValue(el, name as CFString, &value) == .success ? value : nil
  }
  static func string(_ el: AXUIElement, _ name: String) -> String? { attr(el, name) as? String }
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
  static func role(_ el: AXUIElement) -> String? { string(el, kAXRoleAttribute) }
  static let secureRole = "AXSecureTextField"
  static func isSecure(_ el: AXUIElement) -> Bool {
    string(el, kAXSubroleAttribute) == kAXSecureTextFieldSubrole || role(el) == secureRole
  }
  static func pid(of el: AXUIElement) -> pid_t? {
    var pid: pid_t = 0
    return AXUIElementGetPid(el, &pid) == .success ? pid : nil
  }
  /// Whether `el` is a whole app, not a field in it.
  static func isApp(_ el: AXUIElement) -> Bool {
    pid(of: el).map { CFEqual(el, AXUIElementCreateApplication($0)) } ?? false
  }
  /// Asks the system first: NSWorkspace is only updated by the run loop.
  static func frontmostPID() -> pid_t? {
    element(systemWide, kAXFocusedApplicationAttribute).flatMap(pid(of:))
      ?? NSWorkspace.shared.frontmostApplication?.processIdentifier
  }
  static func app(of el: AXUIElement) -> NSRunningApplication? {
    pid(of: el).flatMap { NSRunningApplication(processIdentifier: $0) }
  }
  static func labels(_ el: AXUIElement, role: String?) -> [String] {
    var out = [
      kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute, kAXPlaceholderValueAttribute,
    ].compactMap { string(el, $0) }
    if role == kAXStaticTextRole, let s = string(el, kAXValueAttribute) { out.append(s) }
    if let title = element(el, kAXTitleUIElementAttribute), let s = string(title, kAXValueAttribute)
    {
      out.append(s)
    }
    return out.filter { !$0.isEmpty }
  }
}

@MainActor final class AXFocusObserver {
  let pid: pid_t
  private let observer: AXObserver
  private let onChange: () -> Void
  private var settlePending = false

  init?(pid: pid_t, onChange: @escaping () -> Void) {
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
    AXUIElementSetMessagingTimeout(app, AX.timeout)
    let names = [
      kAXFocusedUIElementChangedNotification, kAXFocusedWindowChangedNotification,
      kAXApplicationActivatedNotification,
    ]
    let added = names.filter {
      AXObserverAddNotification(created, app, $0 as CFString, refcon) == .success
    }
    guard !added.isEmpty else { return nil }
    CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(created), .defaultMode)
  }

  isolated deinit {
    CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .defaultMode)
  }

  func fire() {
    guard !settlePending else { return }
    onChange()
    settlePending = true
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
      guard let self else { return }
      self.settlePending = false
      self.onChange()
    }
  }
}

/// The keys that type each character in the current layout.
enum KeyLayout {
  struct Key: Equatable {
    let code: CGKeyCode
    let shift: Bool
  }

  @MainActor static func current() -> [Unicode.Scalar: Key] {
    guard let input = TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
      let property = TISGetInputSourceProperty(input, "TISPropertyUnicodeKeyLayoutData" as CFString)
    else { return [:] }
    let data = Unmanaged<CFData>.fromOpaque(property).takeUnretainedValue() as Data
    return data.withUnsafeBytes { buf in
      guard let layout = buf.bindMemory(to: UCKeyboardLayout.self).baseAddress else { return [:] }
      var keys: [Unicode.Scalar: Key] = [:]
      for shift in [false, true] {
        for code in CGKeyCode(0)...50 {  // Without the keypad.
          var dead: UInt32 = 0
          var length = 0
          var units = [UniChar](repeating: 0, count: 4)
          let status = UCKeyTranslate(
            layout, code, UInt16(kUCKeyActionDown), shift ? UInt32(shiftKey >> 8) : 0,
            UInt32(LMGetKbdType()), OptionBits(kUCKeyTranslateNoDeadKeysMask), &dead, units.count,
            &length, &units)
          guard status == noErr, length == 1, let s = Unicode.Scalar(units[0]), keys[s] == nil
          else { continue }
          keys[s] = Key(code: code, shift: shift)
        }
      }
      return keys
    }
  }
}

enum Typer {
  /// Variable only for tests. The argument: whether to ask the user.
  nonisolated(unsafe) static var isTrusted: (Bool) -> Bool = {
    AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": $0] as CFDictionary)
  }

  /// False if the user allowed only some apps ("Choose Apps", macOS 27.3). `isTrusted` is true then.
  nonisolated(unsafe) static var isTrustedForAllApps: (Bool) -> Bool = {
    guard #available(macOS 27.3, *) else { return isTrusted($0) }
    return AXIsProcessTrustedWithOptions(
      [
        "AXTrustedCheckOptionPrompt": $0,
        kAXTrustedCheckOptionTargetBundleIdentifier as String: kAXTrustedCheckTargetAllApplications,
      ] as CFDictionary)
  }

  /// macOS 27.3 renamed the Accessibility list in System Settings.
  static func permissionName(
    on version: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
  ) -> String {
    (version.majorVersion, version.minorVersion) >= (27, 3)
      ? "System & App Protection Override" : "Accessibility"
  }

  enum Outcome {
    case filled
    case failed(String)
    case focusLost
  }

  /// For an app element: whether the app is frontmost.
  static func isFocused(_ el: AXUIElement) -> Bool {
    if AX.isApp(el) { return AX.frontmostPID() == AX.pid(of: el) }
    return AX.focused().map { CFEqual($0, el) } ?? false
  }

  /// Polls: some apps, such as terminals, send no focus notifications.
  @MainActor static func waitForFocus(_ el: AXUIElement) async -> Bool {
    let deadline = Date() + 2
    while !isFocused(el) {
      guard AX.isAlive(el), Date() < deadline else { return false }
      try? await Task.sleep(for: .milliseconds(100))
    }
    try? await Task.sleep(for: .milliseconds(100))
    return true
  }

  /// Adds to what the field already contains.
  @MainActor static func type(_ pin: [UInt8], into el: AXUIElement, pressReturn: Bool) -> Outcome {
    guard let text = try? UTF8Span(validating: pin.span) else {
      return .failed("The stored PIN is not valid text. Set the PIN again.")
    }
    var scalars = text.makeUnicodeScalarIterator()
    let source = CGEventSource(stateID: .privateState)
    let keys = KeyLayout.current()
    while let s = scalars.next() {
      guard isFocused(el) else { return .focusLost }
      var units = Array(s.utf16)
      // Some terminals read the key code instead of the text.
      let key = keys[s]
      postKey(key?.code ?? 0, source: source) {
        if key?.shift == true { $0.flags = .maskShift }
        $0.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
      }
      PinVault.wipe(&units)
      usleep(8_000)
    }
    if pressReturn {
      usleep(30_000)
      guard isFocused(el) else { return .focusLost }
      postKey(36, source: source)  // Return
    }
    return .filled
  }

  /// False if the field doesn't report its length.
  static func hasText(_ el: AXUIElement) -> Bool {
    if let length = AX.attr(el, kAXNumberOfCharactersAttribute) as? Int { return length > 0 }
    return AX.string(el, kAXValueAttribute)?.isEmpty == false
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
}

struct FieldRule: Codable, Equatable, Sendable {
  struct Entry: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable { case app, script, parent }

    let kind: Kind
    let path: String
    /// Nil for scripts and ad-hoc or unsigned programs: only their fingerprint is checked.
    let requirement: String?
  }

  let id: UUID
  var name: String
  let stack: [Entry]
  let container: String
  /// A regex for the dialog's texts.
  var text: String

  static let containers: Set<String> = [kAXSheetRole, kAXWindowRole, kAXPopoverRole, "AXDialog"]
  static let maxName = 100
  static let maxPattern = 500
  static let maxText = 1000

  var problem: String? {
    if Self.normalize(name).isEmpty { return "The name is empty." }
    if Self.normalize(text).isEmpty { return "The regular expression is empty." }
    if name.count > Self.maxName { return "The name is longer than \(Self.maxName) characters." }
    // These must not fake the approval dialog's layout.
    for shown in [name, text] + stack.map(\.path)
    where shown.rangeOfCharacter(from: Self.unprintable) != nil {
      return "The rule has line breaks or invisible characters."
    }
    if text.count > Self.maxPattern {
      return "The regular expression is longer than \(Self.maxPattern) characters."
    }
    guard let regex = Self.regex(text) else { return "The regular expression is not valid." }
    if Self.found(regex, in: "") { return "The regular expression matches any text." }
    if !Self.containers.contains(container) { return "The container is unknown." }
    let kinds = stack.map(\.kind)
    guard kinds.first == .app, kinds == [.app, .script, .parent].filter(kinds.contains),
      stack.allSatisfy({ $0.path.hasPrefix("/") })
    else {
      return "The program list is invalid."
    }
    if ProgramStack.isInterpreter(stack[0].path), !kinds.contains(.script) {
      return "\(stack[0].path) runs scripts, but the rule names no script."
    }
    for entry in stack {
      if let requirement = entry.requirement,
        entry.kind == .script || Proc.parse(requirement) == nil
      {
        return "The signature requirement of \(entry.path) is invalid."
      }
    }
    return nil
  }

  func matches(text candidate: String) -> Bool {
    let candidate = Self.normalize(candidate)
    return Self.regex(text).map { Self.found($0, in: candidate) } ?? false
  }

  func matches(executable path: String?) -> Bool {
    guard let path, let first = stack.first else { return false }
    return Self.comparable(first.path) == Self.comparable(path)
  }

  func matches(stack live: ProgramStack) -> Bool {
    live.problem == nil && live.programs.count == stack.count
      && zip(stack, live.programs).allSatisfy {
        $0.kind == $1.kind && Self.comparable($0.path) == Self.comparable($1.path)
      }
  }

  func signaturesOK(_ live: ProgramStack) -> Bool {
    matches(stack: live)
      && zip(stack, live.programs).allSatisfy { entry, program in
        guard let requirement = entry.requirement else { return true }
        guard case .process(let pid, _) = program.probe else { return false }
        return Proc.satisfies(pid, requirement: requirement)
      }
  }

  /// The rule as a trusted-list entry, so a new or edited rule needs approval.
  var approval: Program {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let json = try! encoder.encode(self)  // Strings always encode.
    return Program(
      kind: "rule", path: "rule:" + id.uuidString,
      hash: "sha256:" + Fingerprint.hex(SHA256.hash(data: json)), detail: name)
  }

  private static let unprintable = CharacterSet.controlCharacters.union(.newlines)

  /// Collapses whitespace, drops invisible characters and bounds the length.
  static func normalize(_ text: String) -> String {
    let line = text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    let visible = line.unicodeScalars.filter { !unprintable.contains($0) }
    return String(String(String.UnicodeScalarView(visible)).prefix(maxText))
  }

  /// Finds `text` literally; shortened to the allowed length.
  static func escape(_ text: String) -> String {
    var literal = normalize(text).prefix(maxPattern)
    while true {
      let pattern = NSRegularExpression.escapedPattern(for: String(literal))
      if pattern.count <= maxPattern { return pattern }
      literal.removeLast()
    }
  }

  /// Homebrew's folders contain the version.
  static func comparable(_ path: String) -> String {
    path.replacingOccurrences(
      of: #"/Cellar/([^/]+)/[^/]+/"#, with: "/Cellar/$1/*/", options: .regularExpression)
  }

  private static func regex(_ pattern: String) -> NSRegularExpression? {
    try? NSRegularExpression(pattern: pattern, options: .caseInsensitive)
  }

  private static func found(_ regex: NSRegularExpression, in text: String) -> Bool {
    regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
  }
}

/// The program that owns a field, the script it runs (for interpreters) and its parent.
struct ProgramStack {
  struct Running {
    let kind: FieldRule.Entry.Kind
    let path: String
    let probe: Fingerprint.Probe
  }

  private(set) var programs: [Running] = []
  private(set) var problem: String?

  init(programs: [Running]) { self.programs = programs }

  init(pid: pid_t) {
    guard let path = Proc.exePath(pid) else {
      problem = "The program could not be determined."
      return
    }
    programs.append(Running(kind: .app, path: path, probe: .process(pid: pid, kind: "app")))
    problem = Self.envProblem(pid, path: path)

    if Self.isInterpreter(path) {
      if let args = Proc.arguments(pid)?.args, args.count >= 2, !args[1].hasPrefix("-"),
        let script = Fingerprint.resolveScript(args[1], pid: pid)
      {
        programs.append(
          Running(kind: .script, path: script, probe: .script(argument: args[1], pid: pid)))
      } else {
        problem = problem ?? "\(path) runs scripts, and the script file could not be identified."
      }
    }

    let parent = Proc.parentPID(pid)
    if let parent, parent <= 1 { return }
    guard let parent, let parentPath = Proc.exePath(parent) else {
      problem = problem ?? "The parent process could not be determined."
      return
    }
    programs.append(
      Running(kind: .parent, path: parentPath, probe: .process(pid: parent, kind: "parent")))
    problem = problem ?? Self.envProblem(parent, path: parentPath)
  }

  /// These make a trusted program run other code and still pass every check.
  static let injectingPrefixes = ["DYLD_", "BASH_FUNC_"]
  static let injectingNames: Set<String> = [
    "BASH_ENV", "ENV", "ZDOTDIR",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONUSERBASE",
    "PYTHONEXECUTABLE",
    "RUBYOPT", "RUBYLIB",
    "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB",
    "NODE_OPTIONS", "NODE_PATH",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
    "TCLLIBPATH", "PHPRC", "PHP_INI_SCAN_DIR",
    "SSH_SK_PROVIDER",
  ]

  static func injected(in env: [String]) -> String? {
    env.map { String($0.prefix { $0 != "=" }) }.first { name in
      injectingNames.contains(name) || injectingPrefixes.contains(where: name.hasPrefix)
    }
  }

  private static func envProblem(_ pid: pid_t, path: String) -> String? {
    guard let env = Proc.arguments(pid)?.env else {
      return "The environment of \(path) could not be checked."
    }
    return injected(in: env).map {
      "\(path) was started with \($0), which can change the code it runs."
    }
  }

  static func isInterpreter(_ path: String) -> Bool {
    (path as NSString).lastPathComponent.range(
      of: #"^(osascript|(ba|z|k|da|c|tc)?sh|fish|python[\d.]*|ruby[\d.]*|perl[\d.]*"#
        + #"|node|deno|bun|php[\d.]*|tclsh[\d.]*|wish[\d.]*|java)\z"#,
      options: [.regularExpression, .caseInsensitive]) != nil
  }
}

extension FieldRule {
  struct DraftError: LocalizedError { let errorDescription: String? }

  /// Only name and text can be edited later.
  static func draft(from info: PromptWatcher.Inspection) throws -> FieldRule {
    func refuse(_ why: String) -> DraftError { DraftError(errorDescription: why) }
    guard !info.inWeb else { throw refuse("The field is part of a web page.") }
    guard info.isSecure else { throw refuse("The focused field is not a password field.") }
    guard let container = info.containerRole else {
      throw refuse("The field is not in a window or dialog.")
    }
    guard info.scanDone else { throw refuse("The window is too large to check.") }
    guard info.fieldCount == 1 else {
      throw refuse("The window must have exactly one text field, not \(info.fieldCount).")
    }
    if let problem = info.stack.problem { throw refuse(problem) }
    guard let text = suggestedText(info.texts) else {
      throw refuse("The window has no text that could identify the prompt.")
    }
    for program in info.stack.programs where Fingerprint.compute(program.probe) == nil {
      throw refuse("\(program.path) could not be verified.")
    }

    let script = info.stack.programs.first { $0.kind == .script }
    return FieldRule(
      id: UUID(),
      name: String(
        normalize(script.map { ($0.path as NSString).lastPathComponent } ?? info.appName)
          .prefix(maxName)),
      stack: info.stack.programs.map { program in
        var requirement: String?
        if case .process(let pid, _) = program.probe { requirement = Proc.requirement(of: pid) }
        return Entry(kind: program.kind, path: program.path, requirement: requirement)
      },
      container: container,
      text: escape(text))
  }

  static func suggestedText(_ texts: [String]) -> String? {
    texts.first {
      $0.range(of: #"\bPIN\b"#, options: [.regularExpression, .caseInsensitive]) != nil
    }
      ?? texts.max { $0.count < $1.count }
  }
}

@MainActor final class RuleStore {
  /// Variable only for tests.
  static var shared = RuleStore(file: PrivateFile.directory.appending(path: "rules.json"))

  private struct Contents: Codable {
    let version: Int
    let rules: [FieldRule]
  }

  private(set) var rules: [FieldRule] = []
  /// Set when the file can't be used. No rule is active then.
  private(set) var loadProblem: String?
  private let file: URL
  /// Called before deleting, so restoring the file can't revive the approval.
  private let revoke: (UUID) throws -> Void

  init(file: URL, revoke: @escaping (UUID) throws -> Void = PinVault.revoke) {
    self.file = file
    self.revoke = revoke
    reload()
  }

  var active: [FieldRule] { rules.filter { $0.problem == nil } }

  func reload() {
    rules = []
    loadProblem = nil
    do {
      guard let data = try PrivateFile.read(file) else { return }
      let contents = try JSONDecoder().decode(Contents.self, from: data)
      // Discarded: it also had plain-text rules.
      if contents.version == 1 { return }
      guard contents.version == 2 else {
        loadProblem = "It has the unknown version \(contents.version)."
        return
      }
      guard Set(contents.rules.map(\.id)).count == contents.rules.count else {
        loadProblem = "Two rules have the same id."
        return
      }
      rules = contents.rules
    } catch is DecodingError {
      loadProblem = "It is not valid rules JSON."
    } catch {
      loadProblem = error.localizedDescription
    }
  }

  /// Also replaces an unreadable file.
  func save(_ rule: FieldRule) throws {
    reload()
    var updated = rules
    if let i = updated.firstIndex(where: { $0.id == rule.id }) {
      updated[i] = rule
    } else {
      updated.append(rule)
    }
    try write(updated)
  }

  func delete(_ id: UUID) throws {
    reload()
    guard loadProblem == nil else { return }
    // Revoke first: if writing then fails, the kept rule just needs approving again.
    try revoke(id)
    try write(rules.filter { $0.id != id })
  }

  private func write(_ updated: [FieldRule]) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    try PrivateFile.write(encoder.encode(Contents(version: 2, rules: updated)), to: file)
    rules = updated
    loadProblem = nil
  }
}

@MainActor final class PromptWatcher {
  private static func candidates(_ exe: String?) -> [FieldRule] {
    RuleStore.shared.active.filter { $0.matches(executable: exe) }
  }

  struct Inspection {
    let pid: pid_t
    let isSecure: Bool
    let appName: String
    let candidates: [FieldRule]
    let stack: ProgramStack
    var inWeb = false
    var containerRole: String?
    var fieldCount = 0
    var scanDone = true
    var texts: [String] = []
    var match: FieldRule?
    var programs: [Fingerprint.Observed] = []

    var placed: [FieldRule] { inWeb ? [] : candidates.filter { $0.container == containerRole } }
    var scanOK: Bool { fieldCount == 1 && scanDone }
    var recognized: [FieldRule] { placed.filter { texts.contains(where: $0.matches(text:)) } }

    var rule: FieldRule? {
      guard let match, isSecure, scanOK, programs.count == match.stack.count else { return nil }
      return match
    }
  }

  var onPrompt: ((AXUIElement, Inspection) -> Void)?
  var isPaused = false
  private var running: Bool { fallback != nil }
  private var activation: NSObjectProtocol?
  private var focusObserver: AXFocusObserver?
  private var fallback: Timer?
  private var handled: [AXUIElement] = []
  private var rejected: (element: AXUIElement, at: Date)?
  private var fills: [Date] = []
  private static let recheck: TimeInterval = 2
  private static let ownPID = ProcessInfo.processInfo.processIdentifier

  func start() {
    guard !running else { return }
    activation = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
    ) { [weak self] note in
      let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
      let pid = app?.processIdentifier
      MainActor.assumeIsolated { self?.follow(pid) }
    }
    let t = Timer.scheduledTimer(withTimeInterval: Self.recheck, repeats: true) { [weak self] _ in
      MainActor.assumeIsolated { self?.fallbackTick() }
    }
    t.tolerance = 0.5
    fallback = t
    follow(NSWorkspace.shared.frontmostApplication?.processIdentifier)
  }

  func stop() {
    guard running else { return }
    if let activation { NSWorkspace.shared.notificationCenter.removeObserver(activation) }
    activation = nil
    fallback?.invalidate()
    fallback = nil
    focusObserver = nil
    rejected = nil
  }

  func follow(_ pid: pid_t?) {
    guard running else { return }
    if let pid, focusObserver?.pid != pid {
      focusObserver =
        Self.candidates(Proc.exePath(pid)).isEmpty
        ? nil : AXFocusObserver(pid: pid) { [weak self] in self?.tick() }
    }
    focusObserver?.fire()
  }

  func fallbackTick() {
    let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier
    if let focusObserver, focusObserver.pid == pid {
      tick()
    } else {
      focusObserver = nil
      follow(pid)
    }
  }

  func markHandled(_ el: AXUIElement) {
    handled.removeAll { CFEqual($0, el) || !AX.isAlive($0) }
    handled.append(el)
  }

  func recordFill(at date: Date = Date()) { fills = fills.suffix(2) + [date] }
  func forgetFills() { fills = [] }
  /// Counts all programs together: every `ssh` run is a new process.
  func filledTooOften(now: Date = Date()) -> Bool {
    fills.count { now.timeIntervalSince($0) < 30 } >= 3
  }

  func tick() {
    guard !isPaused, Typer.isTrusted(false), let el = AX.focused() else { return }
    if handled.contains(where: { CFEqual($0, el) && AX.isAlive($0) }) { return }
    if let r = rejected, CFEqual(r.element, el), Date().timeIntervalSince(r.at) < Self.recheck {
      return
    }
    guard AX.isSecure(el) else { return }
    guard let info = Self.inspect(el, stopEarly: true), info.rule != nil else {
      rejected = (el, Date())
      return
    }
    rejected = nil
    markHandled(el)
    onPrompt?(el, info)
  }

  /// `stopEarly` skips reading the window if no rule can match.
  static func inspect(_ el: AXUIElement, stopEarly: Bool = false) -> Inspection? {
    guard let pid = AX.pid(of: el), pid != ownPID else { return nil }
    let candidates = candidates(Proc.exePath(pid))
    if stopEarly && candidates.isEmpty { return nil }
    // Chosen by the app itself, so only fit to show.
    let name = FieldRule.normalize(AX.app(of: el)?.localizedName ?? "")
    var info = Inspection(
      pid: pid, isSecure: AX.isSecure(el),
      appName: name.isEmpty ? "pid \(pid)" : AppDelegate.truncated(name, to: 60),
      candidates: candidates, stack: ProgramStack(pid: pid))

    var texts = AX.labels(el, role: AX.role(el))
    var container = AX.element(el, kAXParentAttribute)
    for _ in 0..<25 {
      guard let node = container else { break }
      let role = AX.role(node)
      if role == "AXWebArea" { info.inWeb = true }
      if let role, FieldRule.containers.contains(role) {
        info.containerRole = role
        break
      }
      container = AX.element(node, kAXParentAttribute)
    }
    if stopEarly && info.placed.isEmpty { return nil }

    if let container, info.containerRole != nil {
      texts += AX.labels(container, role: info.containerRole)
      var queue = AX.children(container)[...]
      var visited = 0
      while let node = queue.popFirst() {
        visited += 1
        guard visited <= 400 else {
          info.scanDone = false
          break
        }
        let role = AX.role(node)
        if role == "AXWebArea" { continue }
        if [kAXTextFieldRole, AX.secureRole, kAXTextAreaRole].contains(role) {
          info.fieldCount += 1
        }
        texts += AX.labels(node, role: role)
        queue += AX.children(node)
      }
    }
    for text in texts.map(FieldRule.normalize) where !text.isEmpty && !info.texts.contains(text) {
      info.texts.append(text)
    }
    guard info.scanOK else { return info }
    info.match = info.recognized.first { $0.signaturesOK(info.stack) }
    if info.match != nil {
      info.programs = info.stack.programs.compactMap { Fingerprint.observe($0.probe) }
    }
    return info
  }
}

@MainActor final class RuleForm {
  let view: NSView
  let nameField = NSTextField()
  private let textField = NSComboBox()
  private let rule: FieldRule
  private let seenTexts: [String]

  init(_ rule: FieldRule, seenTexts: [String]) {
    self.rule = rule
    self.seenTexts = seenTexts

    nameField.stringValue = rule.name
    textField.stringValue = rule.text
    textField.addItems(withObjectValues: seenTexts.map(FieldRule.escape))
    textField.completes = false
    textField.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)

    let stack = NSTextField(wrappingLabelWithString: Self.describe(rule.stack))
    stack.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
    stack.textColor = .secondaryLabelColor
    stack.lineBreakMode = .byCharWrapping

    let labels = ["Name:", "Programs:", "Dialog text (regex):"].map(
      NSTextField.init(labelWithString:))
    let spacing: CGFloat = 8
    let labelWidth = labels.map { $0.fittingSize.width.rounded(.up) }.max()!
    let fieldWidth = AppDelegate.contentWidth - labelWidth - spacing
    stack.preferredMaxLayoutWidth = fieldWidth

    let grid = NSGridView(views: zip(labels, [nameField, stack, textField]).map { [$0, $1] })
    grid.rowSpacing = spacing
    grid.columnSpacing = spacing
    grid.rowAlignment = .firstBaseline
    grid.column(at: 0).xPlacement = .trailing
    grid.column(at: 0).width = labelWidth
    grid.column(at: 1).width = fieldWidth
    for field in [nameField, textField] {
      field.widthAnchor.constraint(equalToConstant: fieldWidth).isActive = true
    }
    grid.frame.size = grid.fittingSize
    view = grid
  }

  var edited: FieldRule {
    var new = rule
    new.name = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    new.text = textField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    return new
  }

  var problem: String? {
    let new = edited
    return new.problem
      ?? (seenTexts.isEmpty || seenTexts.contains(where: new.matches(text:))
        ? nil : "The regular expression doesn’t match the dialog.")
  }

  static func describe(_ stack: [FieldRule.Entry]) -> String {
    stack.map { entry in
      switch entry.kind {
      case .app: entry.path
      case .script: "running \(entry.path)"
      case .parent: "started by \(entry.path)"
      }
    }.joined(separator: "\n")
  }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  /// Makes every alert 520 points wide.
  static let contentWidth: CGFloat = 488

  var statusItem: NSStatusItem!
  let watcher = PromptWatcher()
  /// Variable only for tests, like `unlockPIN` and `focused`.
  var runModal: (NSAlert) -> NSApplication.ModalResponse = { $0.runModal() }
  var unlockPIN: (String) async throws -> (pin: [UInt8], session: PinVault.Session) =
    PinVault.unlock(reason:)
  var busy = false {
    didSet {
      watcher.isPaused = busy
      updateStatusIcon()
    }
  }
  var focused: () -> AXUIElement? = AX.focused
  var frontmostPID: () -> pid_t? = AX.frontmostPID

  var pressReturn: Bool {
    get { UserDefaults.standard.bool(forKey: "pressReturn") }
    set { UserDefaults.standard.set(newValue, forKey: "pressReturn") }
  }
  var autoDetect: Bool {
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
    NSApp.mainMenu = Self.editMenu()

    watcher.onPrompt = { [weak self] el, info in self?.autoFill(el, info) }
    if autoDetect { watcher.start() }

    _ = Typer.isTrusted(true)
    if !PinVault.isSet { DispatchQueue.main.async { self.setPIN() } }
  }

  /// Never visible, but makes ⌘C, ⌘V and so on work in dialogs.
  static func editMenu() -> NSMenu {
    let edit = NSMenu(title: "Edit")
    for (title, action, key) in [
      ("Undo", Selector(("undo:")), "z"), ("Cut", #selector(NSText.cut(_:)), "x"),
      ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"),
      ("Select All", #selector(NSText.selectAll(_:)), "a"),
    ] {
      edit.addItem(withTitle: title, action: action, keyEquivalent: key)
    }
    let main = NSMenu()
    main.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = edit
    return main
  }

  private static let iconIdle = statusImage("MenuBarIcon")
  private static let iconBusy = statusImage("MenuBarIconBusy")

  static func statusImage(_ name: String) -> NSImage? {
    let image =
      Bundle.main.image(forResource: name)
      ?? NSImage(systemSymbolName: "touchid", accessibilityDescription: nil)
    image?.isTemplate = true
    return image
  }

  var status: (text: String, color: NSColor) {
    if busy { return ("Waiting for Touch ID…", .systemOrange) }
    if !PinVault.isSet { return ("No PIN stored", .systemGray) }
    return autoDetect ? ("Ready", .systemGreen) : ("Auto-detect off", .systemGray)
  }

  func updateStatusIcon() {
    guard let button = statusItem?.button else { return }
    let (text, color) = status
    button.image = busy ? Self.iconBusy : Self.iconIdle
    button.appearsDisabled = color == .systemGray
    let tip = text == "Ready" ? "TouchPIN" : "TouchPIN — \(text)"
    button.toolTip = tip
    button.image?.accessibilityDescription = tip
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    updateStatusIcon()
    RuleStore.shared.reload()
    let set = PinVault.isSet
    let usable = set && !busy
    let count = RuleStore.shared.active.count
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    let rules = item("Rules", nil, symbol: "list.bullet")
    rules.submenu = rulesMenu()
    let quit = item(
      "Quit", #selector(NSApplication.terminate(_:)), symbol: "xmark.circle",
      subtitle: version.map { "TouchPIN v\($0)" }, key: "q")
    quit.target = NSApp
    menu.items = [
      statusRow(),
      .separator(),
      item(
        "Type PIN", #selector(typePIN), symbol: "touchid",
        subtitle: "Into the focused field", enabled: usable),
      item(
        "Copy PIN", #selector(copyPIN), symbol: "doc.on.doc", subtitle: "Cleared after 30 s",
        enabled: usable),
      item(
        "Auto-detect", #selector(toggleAutoDetect), symbol: "eye",
        subtitle: count == 0 ? "No rules yet" : count == 1 ? "1 rule" : "\(count) rules",
        on: autoDetect),
      rules,
      .separator(),
      item(
        set ? "Change PIN…" : "Set PIN…", #selector(setPIN), symbol: "key",
        subtitle: "Encrypted with the Secure Enclave", enabled: !busy),
      item("Remove PIN…", #selector(removePIN), symbol: "trash", enabled: usable),
      item("Press Return after PIN", #selector(toggleReturn), symbol: "return", on: pressReturn),
      item(
        "Launch at Login", #selector(toggleLogin), symbol: "power",
        on: SMAppService.mainApp.status == .enabled),
      .separator(),
      quit,
    ]
    if Typer.isTrusted(false), !Typer.isTrustedForAllApps(false) {
      menu.insertItem(
        item(
          "Allow All Apps…", #selector(openAccessibility), symbol: "exclamationmark.triangle.fill",
          subtitle: "Prompts in other apps aren’t seen"), at: 1)
    }
  }

  static func truncated(_ text: String, to limit: Int) -> String {
    text.count <= limit ? text : text.prefix(limit - 1).trimmingCharacters(in: .whitespaces) + "…"
  }

  func rulesMenu() -> NSMenu {
    let store = RuleStore.shared
    let menu = NSMenu()
    if let problem = store.loadProblem {
      menu.addItem(
        item(
          "Rules file can’t be used", nil, symbol: "exclamationmark.triangle.fill",
          subtitle: problem, enabled: false))
    } else if store.rules.isEmpty {
      menu.addItem(item("No rules yet", nil, symbol: nil, enabled: false))
    }
    for rule in store.rules {
      let problem = rule.problem
      let name = rule.name.isEmpty ? "Unnamed rule" : rule.name
      let subtitle = problem.map { "Not used: " + $0 } ?? rule.text
      let row = item(
        Self.truncated(name, to: 40), #selector(editRule(_:)),
        symbol: problem == nil ? nil : "exclamationmark.triangle.fill",
        subtitle: Self.truncated(subtitle, to: 60), enabled: !busy)
      row.toolTip = name + "\n" + subtitle
      row.representedObject = rule.id
      menu.addItem(row)
    }
    menu.addItem(.separator())
    menu.addItem(
      item(
        "Add Rule from Focused Field in 3 s…", #selector(addRule), symbol: "plus",
        subtitle: "Then click into the PIN field", enabled: !busy))
    return menu
  }

  func statusRow() -> NSMenuItem {
    guard Typer.isTrusted(false) else {
      return item(
        "Grant \(Typer.permissionName()) Permission…", #selector(openAccessibility),
        symbol: "exclamationmark.triangle.fill", subtitle: "Needed to fill the PIN")
    }
    let (text, color) = status
    let row = item(text, nil, symbol: nil, enabled: false)
    row.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
      .withSymbolConfiguration(
        .init(pointSize: 8, weight: .regular).applying(.init(paletteColors: [color])))
    return row
  }

  func item(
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

  @objc func addRule() {
    DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
      guard !self.busy else { return }
      guard let el = self.focused(), let info = PromptWatcher.inspect(el) else {
        self.showAlert(
          "No field to make a rule from",
          "Click into the PIN field within 3 seconds. TouchPIN needs \(Typer.permissionName()) permission."
        )
        return
      }
      if let existing = info.rule {
        self.showRule(existing)
        return
      }
      do {
        let draft = try FieldRule.draft(from: info)
        if self.showRule(draft, seenTexts: info.texts) {
          AX.app(of: el)?.activate(options: [])
        }
      } catch {
        self.showAlert("Can’t make a rule for this field", error: error)
      }
    }
  }

  @objc func editRule(_ sender: NSMenuItem) {
    guard !busy, let id = sender.representedObject as? UUID,
      let rule = RuleStore.shared.rules.first(where: { $0.id == id })
    else { return }
    showRule(rule)
  }

  /// Returns whether the rule was saved. Only a new rule has `seenTexts`, from its dialog.
  @discardableResult func showRule(_ rule: FieldRule, seenTexts: [String]? = nil) -> Bool {
    let isNew = seenTexts != nil
    let intro =
      "Fills the PIN when these programs show matching text. You approve the rule on first use."
    let form = RuleForm(rule, seenTexts: seenTexts ?? [])
    let alert = makeAlert(
      isNew ? "Add rule" : "Edit rule", intro,
      buttons: ["Save", "Cancel"] + (isNew ? [] : ["Delete"]))
    if !isNew { alert.buttons[2].hasDestructiveAction = true }
    alert.accessoryView = form.view
    alert.window.initialFirstResponder = form.nameField

    while true {
      switch runModal(alert) {
      case .alertFirstButtonReturn:
        if let problem = form.problem {
          alert.informativeText = problem + "\n\n" + intro
          continue
        }
        return saveRule(form.edited)
      case .alertThirdButtonReturn:
        attempt("Could not delete the rule") { try RuleStore.shared.delete(rule.id) }
        return false
      default: return false
      }
    }
  }

  func saveRule(_ rule: FieldRule) -> Bool {
    let store = RuleStore.shared
    store.reload()
    if let problem = store.loadProblem,
      !confirm(
        "Replace the rules file?", "rules.json can’t be used. \(problem) Its rules will be lost.",
        action: "Replace")
    {
      return false
    }
    return attempt("Could not save the rule") { try store.save(rule) }
  }

  @objc func typePIN() {
    // Many terminals don't tell which field is focused. Then the target is the whole app.
    let app = Typer.isTrusted(false) ? frontmostPID : { nil }
    guard let el = focused() ?? app().map(AXUIElementCreateApplication),
      let info = PromptWatcher.inspect(el)
    else { return showAlert("No field to fill", "Click into the PIN field, then choose Type PIN.") }

    if info.rule != nil {
      guard okToFill(info) else { return }
      watcher.markHandled(el)
    } else {
      let isApp = AX.isApp(el)
      var why = "This field in \(info.appName) is not a recognized PIN prompt."
      if isApp {
        why =
          "\(info.appName) doesn’t tell which field is focused. Without a hidden PIN prompt, the PIN would be visible."
      } else if info.inWeb {
        why += " It is part of a web page."
      } else if !info.isSecure {
        why += " It is not a password field, so the PIN may be visible."
      } else if let problem = info.stack.problem {
        why += " " + problem
      }
      if let path = info.stack.programs.first?.path { why += "\n\nProgram: \(path)" }
      guard
        confirm(
          isApp ? "Type your PIN into \(info.appName)?" : "Type your PIN into this field?",
          why + "\n\nOnly continue if this really is your PIN prompt. Return is not pressed.",
          action: "Type PIN")
      else { return }
    }
    unlockAndType(info, target: el, reactivate: true)
  }

  @objc func copyPIN() {
    guard canUnlock() else { return }
    busy = true
    Task {
      guard var (pin, _) = await unlock(reason: "copy your PIN to the clipboard") else { return }
      busy = false
      let text = String(decoding: pin, as: UTF8.self)
      PinVault.wipe(&pin)
      let pb = NSPasteboard.general
      pb.prepareForNewContents(with: .currentHostOnly)
      pb.setString(text, forType: .string)
      pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
      pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
      let count = pb.changeCount
      clipCount = count
      DispatchQueue.main.asyncAfter(wallDeadline: .now() + 30) {
        if pb.changeCount == count { pb.clearContents() }
      }
    }
  }

  var clipCount: Int?

  func applicationWillTerminate(_ notification: Notification) {
    let pb = NSPasteboard.general
    if pb.changeCount == clipCount { pb.clearContents() }
  }

  func canUnlock() -> Bool {
    if !busy && !PinVault.isSet {
      setPIN()
      return false
    }
    return !busy
  }

  func unlock(reason: String) async -> (pin: [UInt8], session: PinVault.Session)? {
    do {
      return try await unlockPIN(reason)
    } catch {
      busy = false
      report(error)
      return nil
    }
  }

  func autoFill(_ el: AXUIElement, _ info: PromptWatcher.Inspection) {
    let askedAgain = watcher.filledTooOften()
    guard okToFill(info) else { return }
    unlockAndType(info, target: el, reactivate: askedAgain)
  }

  func okToFill(_ info: PromptWatcher.Inspection) -> Bool {
    !watcher.filledTooOften()
      || confirm(
        "Fill the PIN again?",
        """
        \(info.appName) is asking for the PIN, which was already filled \
        3 times in the last 30 seconds. \
        8 wrong PINs in a row block the security key until a reset, which erases its passkeys.

        If the PIN was rejected, cancel and choose Change PIN…
        """,
        action: "Fill Again")
  }

  func unlockAndType(_ info: PromptWatcher.Inspection, target: AXUIElement, reactivate: Bool) {
    guard canUnlock(), Typer.isTrusted(true) else { return }
    busy = true
    Task {
      let reason = "type your PIN into \(info.rule?.name ?? info.appName)"
      guard case (var pin, let session)? = await unlock(reason: reason) else { return }
      let approval = info.rule == nil ? .trusted : approve(info, session: session)
      var outcome: Typer.Outcome?
      if approval != .declined {
        if reactivate || approval == .approved { AX.app(of: target)?.activate(options: []) }
        outcome = await fill(pin, info, target: target)
      }
      PinVault.wipe(&pin)
      busy = false
      switch outcome {
      case .filled: if info.rule != nil { watcher.recordFill() }
      case .focusLost: NSSound.beep()
      case .failed(let why): showAlert("Could not fill the PIN", why + "\n\nNothing was filled.")
      case nil: break
      }
    }
  }

  private func fill(
    _ pin: [UInt8], _ info: PromptWatcher.Inspection, target: AXUIElement
  ) async -> Typer.Outcome {
    let isPrompt = info.rule != nil
    let pressReturn = isPrompt && pressReturn
    guard await Typer.waitForFocus(target) else { return .focusLost }
    if isPrompt && !Fingerprint.unchanged(info.programs) {
      return .failed("A program changed after it was checked.")
    }
    // Typing adds to it, and a wrong PIN uses up an attempt.
    if isPrompt && Typer.hasText(target) {
      return .failed("The field already contains text. Clear it, then choose Type PIN.")
    }
    return Typer.type(pin, into: target, pressReturn: pressReturn)
  }

  enum Approval { case trusted, approved, declined }

  func approve(_ info: PromptWatcher.Inspection, session: PinVault.Session) -> Approval {
    guard let rule = info.rule else { return .declined }
    let ruleEntry = rule.approval
    let pending = session.untrusted([ruleEntry] + info.programs.map(\.program))
    guard !pending.isEmpty else { return .trusted }
    let rulePending = pending.contains { $0.program == ruleEntry }

    var text = pending.map { p, old -> String in
      if p == ruleEntry {
        return """
          Rule “\(rule.name)”: \(old == nil ? "not approved yet" : "CHANGED since you approved it")
          \(RuleForm.describe(rule.stack))
          dialog text matches regex “\(rule.text)”
          """
      }
      guard let old else { return "\(p.path)\nnot seen before: \(p.summary)" }
      return """
        \(p.path)
        CHANGED since you approved it
        was: \(old.summary)
        now: \(p.summary)
        """
    }.joined(separator: "\n\n")
    if session.unreadable {
      text = """
        The list of trusted programs could not be read (damaged or tampered with), \
        so everything counts as new.

        """ + text
    }
    text += """
      \n\nRules change only when you add or edit them. \
      If you didn't expect this, cancel: nothing will be filled.
      """
    let what =
      switch (rulePending, pending.count) {
      case (true, 1): "this rule"
      case (true, _): "this rule and its programs"
      case (false, 1): "this program"
      case (false, _): "these programs"
      }
    guard confirm("Trust \(what) with your PIN?", text, action: "Trust and Fill") else {
      return .declined
    }

    let saved = attempt("Could not save the trusted programs", hint: "Nothing was filled.") {
      try PinVault.trust(
        pending.map(\.program), session: session,
        knownRules: Set(RuleStore.shared.rules.map(\.id)).union([rule.id]))
    }
    return saved ? .approved : .declined
  }

  func report(_ error: Error) {
    if let la = error as? LAError {
      switch la.code {
      case .userCancel, .systemCancel, .appCancel, .userFallback: return
      case .biometryLockout:
        return showAlert(
          "Touch ID is locked", "Unlock your Mac with your password, then try again.")
      case .biometryNotEnrolled, .biometryNotAvailable:
        return showAlert("Touch ID is not available", la.localizedDescription)
      default: break
      }
    }
    showAlert(
      "Could not unlock the PIN", error: error,
      hint: error is PinVault.VaultError ? nil : "Changed your fingerprints? Set the PIN again.")
  }

  @objc func setPIN() {
    guard !busy else { return }
    let width = Self.contentWidth
    let first = NSSecureTextField(frame: NSRect(x: 0, y: 30, width: width, height: 24))
    let second = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: width, height: 24))
    first.placeholderString = "PIN"
    second.placeholderString = "Repeat PIN"
    let box = NSView(frame: NSRect(x: 0, y: 0, width: width, height: 54))
    box.addSubview(first)
    box.addSubview(second)

    let intro = "Encrypted by the Secure Enclave, unlocked by Touch ID. Never leaves this Mac."
    let alert = makeAlert(
      PinVault.isSet ? "Change stored PIN" : "Store your PIN", intro, buttons: ["Save", "Cancel"])
    alert.accessoryView = box
    alert.window.initialFirstResponder = first

    var pin = ""
    while true {
      guard runModal(alert) == .alertFirstButtonReturn else { return }
      pin = first.stringValue
      let problem =
        pin != second.stringValue ? "The PINs don’t match." : PinVault.lengthProblem(pin)
      guard let problem else { break }
      alert.informativeText = problem + "\n\n" + intro
    }
    attempt("Could not store the PIN") {
      try PinVault.store(pin: pin)
      watcher.forgetFills()
    }
    updateStatusIcon()
  }

  @objc func removePIN() {
    guard !busy,
      confirm(
        "Remove the stored PIN?", "TouchPIN can’t fill until you set it again.", action: "Remove")
    else { return }
    attempt("Could not remove the PIN") {
      try PinVault.remove()
      watcher.forgetFills()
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
    let service = SMAppService.mainApp
    attempt(
      "Could not change Launch at Login", hint: "Move TouchPIN.app to /Applications first."
    ) {
      service.status == .enabled ? try service.unregister() : try service.register()
    }
  }

  @objc func openAccessibility() {
    _ = Typer.isTrustedForAllApps(true)
    let url = "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    NSWorkspace.shared.open(URL(string: url)!)
  }

  func makeAlert(_ title: String, _ text: String, buttons: [String] = []) -> NSAlert {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = text
    for b in buttons { a.addButton(withTitle: b) }
    a.accessoryView = NSView(frame: NSRect(x: 0, y: 0, width: Self.contentWidth, height: 0))
    NSApp.activate(ignoringOtherApps: true)
    return a
  }

  func confirm(_ title: String, _ text: String, action: String) -> Bool {
    runModal(makeAlert(title, text, buttons: ["Cancel", action])) == .alertSecondButtonReturn
  }

  /// Shows an alert if `action` fails.
  @discardableResult func attempt(
    _ title: String, hint: String? = nil, _ action: () throws -> Void
  ) -> Bool {
    do {
      try action()
      return true
    } catch {
      showAlert(title, error: error, hint: hint)
      return false
    }
  }

  func showAlert(_ title: String, error: Error, hint: String? = nil) {
    showAlert(title, error.localizedDescription + (hint.map { "\n\n" + $0 } ?? ""))
  }

  func showAlert(_ title: String, _ text: String) { _ = runModal(makeAlert(title, text)) }
}

public enum TouchPINApp {
  @MainActor public static func run() {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    // NSApplication holds its delegate weakly.
    withExtendedLifetime(delegate) { app.run() }
  }
}
