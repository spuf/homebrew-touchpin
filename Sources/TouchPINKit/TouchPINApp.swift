import AppKit
import ApplicationServices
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

  static func isValidRequirement(_ requirement: String) -> Bool { parse(requirement) != nil }

  private static func parse(_ requirement: String) -> SecRequirement? {
    var req: SecRequirement?
    let status = SecRequirementCreateWithString(requirement as CFString, [], &req)
    return status == errSecSuccess ? req : nil
  }

  /// Nil for ad-hoc signatures: theirs names one exact build, so it would break on every update.
  static func designatedRequirement(_ pid: pid_t) -> String? {
    guard let code = code(of: pid), SecCodeCheckValidity(code, [], nil) == errSecSuccess else {
      return nil
    }
    let staticCode = unsafeBitCast(code, to: SecStaticCode.self)
    var info: CFDictionary?
    var req: SecRequirement?
    var text: CFString?
    guard
      SecCodeCopySigningInformation(
        staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
      let flags = (info as? [String: Any])?[kSecCodeInfoFlags as String] as? UInt32,
      !SecCodeSignatureFlags(rawValue: flags).contains(.adhoc),
      SecCodeCopyDesignatedRequirement(staticCode, [], &req) == errSecSuccess, let req,
      SecRequirementCopyString(req, [], &text) == errSecSuccess
    else { return nil }
    return text as String?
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

  static func parentPID(_ pid: pid_t) -> pid_t? {
    bsdInfo(pid).map { pid_t($0.pbi_ppid) }
  }

  /// The end of the microsecond the process started in.
  static func startTime(_ pid: pid_t) -> timespec? {
    guard let info = bsdInfo(pid) else { return nil }
    let usec = Int(info.pbi_start_tvusec) + 1
    return timespec(
      tv_sec: Int(info.pbi_start_tvsec) + usec / 1_000_000,
      tv_nsec: (usec % 1_000_000) * 1000)
  }

  static func isLater(_ a: timespec, than b: timespec) -> Bool {
    a.tv_sec != b.tv_sec ? a.tv_sec > b.tv_sec : a.tv_nsec > b.tv_nsec
  }

  static func arguments(_ pid: pid_t) -> [String]? { procArgs(pid)?.args }

  /// The `NAME=value` strings the process was started with.
  static func environment(_ pid: pid_t) -> [String]? { procArgs(pid)?.env }

  private static func procArgs(_ pid: pid_t) -> (args: [String], env: [String])? {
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
    func next() -> String {
      let start = i
      while i < size && buf[i] != 0 { i += 1 }
      defer { i += 1 }
      return String(decoding: buf[start..<i], as: UTF8.self)
    }
    var args: [String] = []
    while args.count < argc && i < size { args.append(next()) }
    var env: [String] = []
    while i < size {
      let entry = next()
      if entry.isEmpty { break }
      env.append(entry)
    }
    return (args, env)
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

  /// `path` with every symbolic link resolved, or nil if a link was made or changed after
  /// `linksNotChangedAfter`: re-pointing a link creates a new one.
  static func resolve(_ path: String, linksNotChangedAfter limit: timespec) -> String? {
    var pending = path.split(separator: "/").map(String.init)
    var resolved: [String] = []
    var links = 0
    while !pending.isEmpty {
      let component = pending.removeFirst()
      if component.isEmpty || component == "." { continue }
      if component == ".." {
        _ = resolved.popLast()
        continue
      }
      let candidate = "/" + (resolved + [component]).joined(separator: "/")
      var st = stat()
      guard lstat(candidate, &st) == 0 else { return nil }
      guard (st.st_mode & S_IFMT) == S_IFLNK else {
        resolved.append(component)
        continue
      }
      links += 1
      guard links <= 32, !isLater(st.st_ctimespec, than: limit) else { return nil }
      var target = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
      let n = readlink(candidate, &target, Int(MAXPATHLEN))
      guard n > 0 else { return nil }
      let text = String(decoding: target[..<n].map { UInt8(bitPattern: $0) }, as: UTF8.self)
      if text.hasPrefix("/") { resolved = [] }
      pending = text.split(separator: "/").map(String.init) + pending
    }
    return "/" + resolved.joined(separator: "/")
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

/// Files in Application Support that only this user may read or write.
enum PrivateFile {
  static let directory = URL.applicationSupportDirectory.appending(
    path: "TouchPIN", directoryHint: .isDirectory)

  static func write(_ data: Data, to file: URL) throws {
    let directory = file.deletingLastPathComponent()
    let fm = FileManager.default
    try fm.createDirectory(
      at: directory, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)

    let name = file.deletingPathExtension().lastPathComponent
    let tmp = directory.appendingPathComponent(".\(name).\(UUID().uuidString).tmp")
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

  /// Nil if the file does not exist.
  static func read(_ file: URL) throws -> Data? {
    let opened: (handle: FileHandle, info: stat)
    do {
      opened = try Proc.openRegularFile(file.path)
    } catch let e as POSIXError where e.code == .ENOENT {
      return nil
    }
    guard opened.info.st_uid == getuid() else { throw POSIXError(.EPERM) }
    return try opened.handle.readToEnd() ?? Data()
  }
}

struct Program: Codable, Hashable {
  let kind: String
  let path: String
  let hash: String
  let detail: String?

  var shortHash: String {
    guard let colon = hash.firstIndex(of: ":") else { return String(hash.prefix(12)) }
    // A cdhash is SHA-256 cut to 160 bits, not SHA-1.
    let kind = hash[..<colon] == "cdhash" ? "cdhash-sha256/160" : hash[..<colon]
    return kind + ":" + hash[hash.index(after: colon)...].prefix(12)
  }

  /// The rule this entry approves, if it is a rule's entry.
  var ruleID: UUID? {
    guard kind == "rule", path.hasPrefix("rule:") else { return nil }
    return UUID(uuidString: String(path.dropFirst(5)))
  }

  var summary: String { shortHash + (detail.map { " (\($0))" } ?? "") }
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
    guard let path = Proc.executablePath(pid) else { return nil }
    if let code = Proc.code(of: pid) {
      switch SecCodeCheckValidity(code, [], nil) {
      case errSecSuccess: return signed(code, path: path, kind: kind)
      case errSecCSUnsigned: break
      default: return nil
      }
    }
    guard let started = Proc.startTime(pid),
      let digest = sha256(ofFile: path, maxSize: 512 * 1024 * 1024, notChangedAfter: started)
    else { return nil }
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

  /// Nil if a symbolic link on the way was changed after the program started, since the
  /// program may have read another file through it.
  static func resolveScript(_ argument: String, pid: pid_t) -> String? {
    var path = argument
    if !path.hasPrefix("/") {
      guard let cwd = Proc.currentDirectory(pid) else { return nil }
      path = (cwd as NSString).appendingPathComponent(path)
    }
    guard let started = Proc.startTime(pid),
      let linked = Proc.resolve(path, linksNotChangedAfter: started),
      let real = realpath(linked, nil)
    else { return nil }
    defer { free(real) }
    return String(cString: real)
  }

  /// Nil if the script changed after the program started: it may have run another version.
  static func ofScript(_ argument: String, pid: pid_t) -> Program? {
    guard let resolved = resolveScript(argument, pid: pid), let started = Proc.startTime(pid),
      let digest = sha256(ofFile: resolved, maxSize: 1024 * 1024, notChangedAfter: started)
    else { return nil }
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

  static func sha256(ofFile path: String, maxSize: Int, notChangedAfter: timespec? = nil)
    -> String?
  {
    guard let opened = try? Proc.openRegularFile(path), opened.info.st_size <= maxSize,
      !(notChangedAfter.map { Proc.isLater(opened.info.st_ctimespec, than: $0) } ?? false)
    else { return nil }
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
    case noSecureEnclave, notSet, corrupt, accessControl, changed, invalidLength, outdated,
      replaced
    var errorDescription: String? {
      switch self {
      case .invalidLength: return PinVault.lengthRule
      case .noSecureEnclave: return "This Mac has no Secure Enclave / Touch ID."
      case .notSet: return "No PIN stored yet."
      case .corrupt: return "Stored PIN data is unreadable."
      case .accessControl: return "Could not create Touch ID access control."
      case .changed: return "The stored PIN was changed in the meantime."
      case .outdated: return "The stored PIN uses an older format."
      case .replaced: return "The stored PIN data was replaced or restored from an older copy."
      }
    }
    var recoverySuggestion: String? {
      switch self {
      case .corrupt, .outdated, .replaced: "Set the PIN again."
      default: nil
      }
    }
  }

  static let version = 3

  /// The PIN is sealed under a key that needs both Secure Enclave keys: P-256 ECDH and
  /// ML-KEM-1024, so it stays safe unless both are broken.
  struct Blob: Codable, Sendable {
    let version: Int
    /// Secure Enclave P-256 key agreement key, wrapped.
    let ecKey: Data
    /// The ephemeral P-256 public key used with `ecKey`.
    let ephemeral: Data
    /// Secure Enclave ML-KEM-1024 key, wrapped.
    let kemKey: Data
    let kemCiphertext: Data
    let sealed: Data
    let trusted: Data?

    /// Everything the keys come from, authenticated together with the PIN.
    var header: Data {
      var d = Data("TouchPIN v\(PinVault.version)".utf8)
      for part in [ecKey, ephemeral, kemKey, kemCiphertext] {
        withUnsafeBytes(of: UInt32(part.count).bigEndian) { d.append(contentsOf: $0) }
        d.append(part)
      }
      return d
    }

    /// Binds the trusted list to this exact sealed PIN.
    var trustAAD: Data { header + Data(SHA384.hash(data: sealed)) }

    /// Identifies this vault in the rollback guard.
    var id: String { Fingerprint.hex(Data(SHA384.hash(data: header + sealed))) }

    func with(sealed: Data? = nil, trusted: Data?) -> Blob {
      Blob(
        version: version, ecKey: ecKey, ephemeral: ephemeral, kemKey: kemKey,
        kemCiphertext: kemCiphertext, sealed: sealed ?? self.sealed, trusted: trusted)
    }
  }

  struct TrustList: Codable {
    /// Must equal the rollback guard's, so an older copy of the list is not accepted.
    let generation: UInt64
    let programs: [Program]
  }

  struct Session: Sendable {
    let trusted: [Program]
    let trustedUnreadable: Bool
    let trustKey: SymmetricKey
    let blob: Blob
    /// The rollback guard's generation when unlocked.
    let generation: UInt64
  }

  struct Keys {
    let pin: SymmetricKey
    let trust: SymmetricKey
  }

  /// Variable only so tests can point it elsewhere.
  nonisolated(unsafe) static var file = PrivateFile.directory.appending(path: "pin.json")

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

    let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
    let ephemeral = P256.KeyAgreement.PrivateKey()
    let ecShared = try ephemeral.sharedSecretFromKeyAgreement(with: ecKey.publicKey)
    let kem = try kemKey.publicKey.encapsulate()

    let unsealed = Blob(
      version: version,
      ecKey: ecKey.dataRepresentation,
      ephemeral: ephemeral.publicKey.rawRepresentation,
      kemKey: kemKey.dataRepresentation,
      kemCiphertext: kem.encapsulated,
      sealed: Data(),
      trusted: nil)
    let keys = derive(
      kem: kem.sharedSecret, ec: ecShared,
      transcript: transcript(unsealed, ecPublic: ecKey.publicKey, kemPublic: kemKey.publicKey))
    guard
      let sealed = try AES.GCM.seal(bytes, using: keys.pin, authenticating: unsealed.header)
        .combined
    else { throw VaultError.corrupt }

    let blob = unsealed.with(sealed: sealed, trusted: nil)
    try write(blob)
    try VaultGuard.save(.init(vault: blob.id, generation: 0, revokedRules: []))
  }

  private static func write(_ blob: Blob) throws {
    try PrivateFile.write(JSONEncoder().encode(blob), to: file)
  }

  private static func read() throws -> Data {
    let data: Data?
    do { data = try PrivateFile.read(file) } catch { throw VaultError.corrupt }
    guard let data else { throw VaultError.notSet }
    return data
  }

  static func loadBlob() throws -> Blob {
    struct Versioned: Decodable { let version: Int }
    let data = try read()
    guard let found = try? JSONDecoder().decode(Versioned.self, from: data) else {
      throw VaultError.corrupt
    }
    if found.version < version { throw VaultError.outdated }
    guard found.version == version, let blob = try? JSONDecoder().decode(Blob.self, from: data)
    else { throw VaultError.corrupt }
    return blob
  }

  /// The stored vault and its rollback guard, checked before asking for Touch ID.
  static func loadChecked() throws -> (blob: Blob, guard: VaultGuard.Record) {
    let blob = try loadBlob()
    guard let record = try VaultGuard.load(), record.vault == blob.id else {
      throw VaultError.replaced
    }
    return (blob, record)
  }

  static func unlock(reason: String) async throws -> (pin: [UInt8], session: Session) {
    let (blob, record) = try loadChecked()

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

    let ecKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: blob.ecKey, authenticationContext: context)
    let kemKey = try SecureEnclave.MLKEM1024.PrivateKey(
      dataRepresentation: blob.kemKey, authenticationContext: context)
    let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: blob.ephemeral)
    let ecShared = try ecKey.sharedSecretFromKeyAgreement(with: ephemeral)
    let kemShared = try kemKey.decapsulate(blob.kemCiphertext)
    let keys = derive(
      kem: kemShared, ec: ecShared,
      transcript: transcript(blob, ecPublic: ecKey.publicKey, kemPublic: kemKey.publicKey))

    var plain = try AES.GCM.open(
      AES.GCM.SealedBox(combined: blob.sealed), using: keys.pin, authenticating: blob.header)
    defer { plain.resetBytes(in: 0..<plain.count) }
    guard !plain.isEmpty else { throw VaultError.corrupt }
    let (trusted, unreadable) = readTrusted(blob, key: keys.trust, guard: record)
    let session = Session(
      trusted: trusted, trustedUnreadable: unreadable, trustKey: keys.trust, blob: blob,
      generation: record.generation)
    return ([UInt8](plain), session)
  }

  /// The trusted programs, without approvals of deleted rules. Unreadable if damaged, or if it
  /// is not the copy the rollback guard expects.
  static func readTrusted(_ blob: Blob, key: SymmetricKey, guard record: VaultGuard.Record)
    -> (programs: [Program], unreadable: Bool)
  {
    guard let data = blob.trusted else { return ([], record.generation != 0) }
    guard let box = try? AES.GCM.SealedBox(combined: data),
      let json = try? AES.GCM.open(box, using: key, authenticating: blob.trustAAD),
      let list = try? JSONDecoder().decode(TrustList.self, from: json),
      list.generation == record.generation
    else { return ([], true) }
    let revoked = Set(record.revokedRules)
    return (list.programs.filter { $0.ruleID.map { !revoked.contains($0) } ?? true }, false)
  }

  /// Adds the programs, replacing earlier entries for the same paths. Approvals of rules that
  /// were deleted or are not in `knownRules` are dropped.
  static func trust(_ programs: [Program], session: Session, knownRules: Set<UUID>) throws {
    let blob = session.blob
    let current = try loadBlob()
    guard current.id == blob.id, let record = try VaultGuard.load(), record.vault == blob.id,
      record.generation == session.generation
    else { throw VaultError.changed }

    let revoked = Set(record.revokedRules)
    let paths = Set(programs.map(\.path))
    let kept = session.trusted.filter { p in
      guard !paths.contains(p.path) else { return false }
      guard let id = p.ruleID else { return true }
      return knownRules.contains(id) && !revoked.contains(id)
    }
    let list = TrustList(generation: record.generation + 1, programs: kept + programs)
    guard
      let sealed = try AES.GCM.seal(
        JSONEncoder().encode(list), using: session.trustKey, authenticating: blob.trustAAD
      ).combined
    else { throw VaultError.corrupt }
    // File first: if the guard isn't updated, the generations differ and approvals reset.
    try write(blob.with(trusted: sealed))
    try VaultGuard.save(.init(vault: blob.id, generation: list.generation, revokedRules: []))
  }

  static func wipe<T: BitwiseCopyable>(_ bytes: inout [T]) {
    bytes.withUnsafeMutableBytes { buf in
      if let base = buf.baseAddress { _ = memset_s(base, buf.count, 0, buf.count) }
    }
    bytes.removeAll()
  }

  static func remove() throws {
    if isSet { try FileManager.default.removeItem(at: file) }
    try VaultGuard.delete()
  }

  /// Every public value the shared secrets depend on.
  static func transcript(
    _ blob: Blob, ecPublic: P256.KeyAgreement.PublicKey, kemPublic: MLKEM1024.PublicKey
  ) -> Data {
    var h = SHA384()
    h.update(data: blob.ephemeral)
    h.update(data: ecPublic.rawRepresentation)
    h.update(data: kemPublic.rawRepresentation)
    h.update(data: blob.kemCiphertext)
    return Data(h.finalize())
  }

  private static func derive(kem: SymmetricKey, ec: SharedSecret, transcript: Data) -> Keys {
    var ikm = kem.withUnsafeBytes { [UInt8]($0) }
    ec.withUnsafeBytes { ikm.append(contentsOf: $0) }
    defer { wipe(&ikm) }
    return derive(ikm: ikm, transcript: transcript)
  }

  /// HKDF-SHA384 over ML-KEM secret ‖ ECDH secret, giving AES-256 keys.
  static func derive(ikm: [UInt8], transcript: Data) -> Keys {
    let input = SymmetricKey(data: ikm)
    func key(_ label: String) -> SymmetricKey {
      HKDF<SHA384>.deriveKey(
        inputKeyMaterial: input, salt: Data(), info: Data(label.utf8) + transcript,
        outputByteCount: 32)
    }
    return Keys(pin: key("TouchPIN v3 pin"), trust: key("TouchPIN v3 trust"))
  }
}

extension PinVault.Session {
  func untrusted(_ programs: [Program]) -> [(program: Program, previous: Program?)] {
    let known = Dictionary(trusted.map { ($0.path, $0) }, uniquingKeysWith: { a, _ in a })
    return programs.compactMap { p in known[p.path]?.hash == p.hash ? nil : (p, known[p.path]) }
  }
}

/// Remembers, outside pin.json, which vault and which copy of its trusted list are current, and
/// which rules were deleted since. Restoring an older pin.json is then noticed.
enum VaultGuard {
  struct Record: Codable, Equatable, Sendable {
    let vault: String
    let generation: UInt64
    let revokedRules: [UUID]
  }

  /// Variable only so tests can use memory instead of the keychain.
  nonisolated(unsafe) static var store: any GuardStore = KeychainGuardStore()

  /// Nil if missing or unreadable.
  static func load() throws -> Record? {
    guard let data = try store.load() else { return nil }
    return try? JSONDecoder().decode(Record.self, from: data)
  }

  static func save(_ record: Record) throws {
    try store.save(JSONEncoder().encode(record))
  }

  /// Makes the rule's approval invalid. Needs no Touch ID.
  static func revoke(_ rule: UUID) throws {
    guard let r = try load(), !r.revokedRules.contains(rule) else { return }
    try save(.init(vault: r.vault, generation: r.generation, revokedRules: r.revokedRules + [rule]))
  }

  static func delete() throws { try store.delete() }
}

protocol GuardStore: Sendable {
  func load() throws -> Data?
  func save(_ data: Data) throws
  func delete() throws
}

/// A login keychain item. Its default access list lets only TouchPIN read or change it silently,
/// and every release is signed with the same certificate.
struct KeychainGuardStore: GuardStore {
  private var query: [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "local.touchpin",
      kSecAttrAccount as String: "vault-guard",
    ]
  }

  func load() throws -> Data? {
    var q = query
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    try check(status)
    return result as? Data
  }

  func save(_ data: Data) throws {
    let status = SecItemUpdate(
      query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    guard status == errSecItemNotFound else { return try check(status) }
    var q = query
    q[kSecValueData as String] = data
    q[kSecAttrLabel as String] = "TouchPIN vault guard"
    try check(SecItemAdd(q as CFDictionary, nil))
  }

  func delete() throws {
    let status = SecItemDelete(query as CFDictionary)
    if status != errSecItemNotFound { try check(status) }
  }

  private func check(_ status: OSStatus) throws {
    guard status == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
  }
}

enum AX {
  static let messagingTimeout: Float = 0.25

  nonisolated(unsafe) private static let systemWide: AXUIElement = {
    let e = AXUIElementCreateSystemWide()
    AXUIElementSetMessagingTimeout(e, messagingTimeout)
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
  private static func roleAnd(_ name: String, of el: AXUIElement) -> (
    role: String?, other: CFTypeRef?
  ) {
    var values: CFArray?
    let names = [kAXRoleAttribute, name] as CFArray
    guard AXUIElementCopyMultipleAttributeValues(el, names, [], &values) == .success,
      let list = values as? [CFTypeRef], list.count == 2
    else { return (nil, nil) }
    return (list[0] as? String, list[1])
  }
  static func roleAndSubrole(_ el: AXUIElement) -> (role: String?, subrole: String?) {
    let (role, subrole) = roleAnd(kAXSubroleAttribute, of: el)
    return (role, subrole as? String)
  }
  static func roleAndParent(_ el: AXUIElement) -> (role: String?, parent: AXUIElement?) {
    let (role, parent) = roleAnd(kAXParentAttribute, of: el)
    return (role, parent.flatMap(asElement))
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
    AXUIElementSetMessagingTimeout(app, AX.messagingTimeout)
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
  private static let timeout: TimeInterval = 2

  init(on target: AXUIElement, done: @escaping (Bool) -> Void) {
    self.target = target
    self.done = done
    let t = Timer(timeInterval: Self.timeout, repeats: false) { [weak self] _ in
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
  static func isTrusted(prompt: Bool) -> Bool { trustCheck(prompt) }

  /// What System Settings calls the Accessibility permission in Privacy & Security:
  /// macOS 27.3 renamed the list.
  static func permissionName(
    on version: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
  ) -> String {
    (version.majorVersion, version.minorVersion) >= (27, 3)
      ? "System & App Protection Override" : "Accessibility"
  }

  /// Replaced by tests, so they never show the system prompt.
  nonisolated(unsafe) static var trustCheck: (Bool) -> Bool = { prompt in
    AXIsProcessTrustedWithOptions(["AXTrustedCheckOptionPrompt": prompt] as CFDictionary)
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

  /// Types the PIN as keystrokes, which are added to what the field already contains.
  static func type(_ pin: [UInt8], into el: AXUIElement, pressReturn: Bool) -> Outcome {
    withScalars(pin) { scalars in
      let source = CGEventSource(stateID: .privateState)
      for s in scalars {
        guard isFocused(el) else { return .focusLost }
        var units = Array(s.utf16)
        postKey(0, source: source) {
          $0.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        }
        PinVault.wipe(&units)
        usleep(8_000)
      }
      if pressReturn {
        usleep(30_000)
        guard isFocused(el) else { return .focusLost }
        postKey(returnKeyCode, source: source)
      }
      return .filled
    }
  }

  /// False if the field doesn't report its length.
  static func hasText(_ el: AXUIElement) -> Bool {
    if let length = AX.attr(el, kAXNumberOfCharactersAttribute) as? Int { return length > 0 }
    return AX.string(el, kAXValueAttribute)?.isEmpty == false
  }

  private static func withScalars(
    _ pin: [UInt8], _ body: ([Unicode.Scalar]) -> Outcome
  ) -> Outcome {
    guard var scalars = decode(pin) else { return .failed(invalidPIN) }
    defer { PinVault.wipe(&scalars) }
    return body(scalars)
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

struct FieldRule: Codable, Equatable, Sendable {
  struct Entry: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable { case app, script, parent }

    let kind: Kind
    let path: String
    /// Missing for scripts and for ad-hoc or unsigned programs: only their fingerprint is checked.
    let requirement: String?
  }

  let id: UUID
  var name: String
  let stack: [Entry]
  let container: String
  var text: String
  var isRegex: Bool

  static let containers: Set<String> = [
    kAXSheetRole, kAXWindowRole, kAXPopoverRole, "AXDialog",
  ]
  static let maxNameLength = 100
  static let maxPatternLength = 500
  static let maxTextLength = 1000

  /// Why this rule must not be used, or nil if it is valid.
  var problem: String? {
    if Self.normalize(name).isEmpty { return "The name is empty." }
    if Self.normalize(text).isEmpty { return "The dialog text is empty." }
    if name.count > Self.maxNameLength {
      return "The name is longer than \(Self.maxNameLength) characters."
    }
    // The approval dialog shows these, so they must not be able to fake its layout.
    for shown in [name, text] + stack.map(\.path)
    where shown.rangeOfCharacter(from: Self.unprintable) != nil {
      return "The rule contains line breaks or invisible characters."
    }
    if text.count > Self.maxPatternLength {
      return "The dialog text is longer than \(Self.maxPatternLength) characters."
    }
    if isRegex {
      guard let regex = Self.regex(text) else {
        return "The dialog text is not a valid regular expression."
      }
      if Self.found(regex, in: "") { return "The regular expression matches any text." }
    }
    if !Self.containers.contains(container) { return "The container is unknown." }
    return stackProblem
  }

  private var stackProblem: String? {
    let kinds = stack.map(\.kind)
    let valid: [[Entry.Kind]] = [
      [.app], [.app, .script], [.app, .parent], [.app, .script, .parent],
    ]
    guard valid.contains(kinds), stack.allSatisfy({ $0.path.hasPrefix("/") }) else {
      return "The program list is invalid."
    }
    if ProgramStack.isInterpreter(stack[0].path), !kinds.contains(.script) {
      return "\(stack[0].path) runs scripts, but the rule names no script."
    }
    for entry in stack {
      guard let requirement = entry.requirement else { continue }
      if entry.kind == .script || !Proc.isValidRequirement(requirement) {
        return "The signature requirement of \(entry.path) is invalid."
      }
    }
    return nil
  }

  func matches(text candidate: String) -> Bool {
    let candidate = Self.normalize(candidate)
    if isRegex { return Self.regex(text).map { Self.found($0, in: candidate) } ?? false }
    let needle = Self.normalize(text)
    return !needle.isEmpty && candidate.range(of: needle, options: .caseInsensitive) != nil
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

  var textSummary: String { (isRegex ? "matches regex" : "contains") + " “\(text)”" }

  /// The rule as an entry of the approved-program list, so a new or edited rule needs approval.
  var approval: Program? {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    guard let json = try? encoder.encode(self) else { return nil }
    return Program(
      kind: "rule", path: "rule:" + id.uuidString,
      hash: "sha256:" + Fingerprint.hex(Data(SHA256.hash(data: json))), detail: name)
  }

  private static let unprintable = CharacterSet.controlCharacters.union(.newlines)

  /// Collapses whitespace, so line breaks in a dialog don't matter, drops invisible characters
  /// and bounds the length.
  static func normalize(_ text: String) -> String {
    let line = text.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    let visible = line.unicodeScalars.filter { !unprintable.contains($0) }
    return String(String(String.UnicodeScalarView(visible)).prefix(maxTextLength))
  }

  /// Homebrew moves a program to a new folder with each version.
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

/// The program that owns a field, the script it runs (for interpreters) and its direct parent.
struct ProgramStack {
  struct Running {
    let kind: FieldRule.Entry.Kind
    let path: String
    let probe: Fingerprint.Probe
  }

  private(set) var programs: [Running] = []
  private(set) var parentPID: pid_t?
  private(set) var problem: String?

  init(programs: [Running]) { self.programs = programs }

  init(pid: pid_t) {
    guard let path = Proc.executablePath(pid) else {
      problem = "The program could not be determined."
      return
    }
    programs.append(Running(kind: .app, path: path, probe: .process(pid: pid, kind: "app")))
    problem = Self.environmentProblem(pid, path: path)

    if Self.isInterpreter(path) {
      if let args = Proc.arguments(pid), args.count >= 2, !args[1].hasPrefix("-"),
        let script = Fingerprint.resolveScript(args[1], pid: pid)
      {
        programs.append(
          Running(kind: .script, path: script, probe: .script(argument: args[1], pid: pid)))
      } else {
        problem =
          problem ?? "\(path) runs scripts, and the script file could not be identified."
      }
    }

    guard let parent = Proc.parentPID(pid) else {
      problem = problem ?? "The parent process could not be determined."
      return
    }
    guard parent > 1 else { return }
    guard let parentPath = Proc.executablePath(parent) else {
      problem = problem ?? "The parent process could not be determined."
      return
    }
    parentPID = parent
    programs.append(
      Running(kind: .parent, path: parentPath, probe: .process(pid: parent, kind: "parent")))
    problem = problem ?? Self.environmentProblem(parent, path: parentPath)
  }

  /// Environment variables that make a program load other code: a trusted program started with
  /// them may run anything and still pass every fingerprint and signature check.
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

  /// The first variable in `env` (`NAME=value` strings) that can inject code.
  static func injectingVariable(in env: [String]) -> String? {
    for entry in env {
      let name = String(entry.prefix { $0 != "=" })
      if injectingNames.contains(name) || injectingPrefixes.contains(where: name.hasPrefix) {
        return name
      }
    }
    return nil
  }

  private static func environmentProblem(_ pid: pid_t, path: String) -> String? {
    guard let env = Proc.environment(pid) else {
      return "The environment of \(path) could not be checked."
    }
    return injectingVariable(in: env).map {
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
  enum DraftError: LocalizedError {
    case refused(String)
    var errorDescription: String? { if case .refused(let why) = self { why } else { nil } }
  }

  /// A rule for the inspected field, with everything but name and text fixed.
  static func draft(from info: PromptWatcher.Inspection) throws -> FieldRule {
    func refuse(_ why: String) -> DraftError { .refused(why) }
    guard !info.inWebContent else { throw refuse("The field is part of a web page.") }
    guard info.isSecure else { throw refuse("The focused field is not a password field.") }
    guard let container = info.containerRole else {
      throw refuse("The field is not in a window or dialog.")
    }
    guard info.dialogScanComplete else { throw refuse("The window is too large to check.") }
    guard info.textFieldCount == 1 else {
      throw refuse("The window must have exactly one text field, not \(info.textFieldCount).")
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
          .prefix(maxNameLength)),
      stack: info.stack.programs.map { program in
        var requirement: String?
        if case .process(let pid, _) = program.probe {
          requirement = Proc.designatedRequirement(pid)
        }
        return Entry(kind: program.kind, path: program.path, requirement: requirement)
      },
      container: container,
      text: text,
      isRegex: false)
  }

  static func suggestedText(_ texts: [String]) -> String? {
    let text =
      texts.first {
        $0.range(of: #"\bPIN\b"#, options: [.regularExpression, .caseInsensitive]) != nil
      }
      ?? texts.max { $0.count < $1.count }
    return text.map { String($0.prefix(maxPatternLength)) }
  }
}

@MainActor
final class RuleStore {
  /// Variable only so tests can point it elsewhere.
  static var shared = RuleStore(file: PrivateFile.directory.appending(path: "rules.json"))

  private struct Contents: Codable {
    let version: Int
    let rules: [FieldRule]
  }

  private(set) var rules: [FieldRule] = []
  /// Set when the file exists but can't be used. No rule is active then.
  private(set) var loadProblem: String?
  private let file: URL
  /// Called before a rule is deleted, so its approval can't be revived by restoring the file.
  private let revoke: (UUID) throws -> Void

  init(file: URL, revoke: @escaping (UUID) throws -> Void = VaultGuard.revoke) {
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
      guard contents.version == 1 else {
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

  /// Adds the rule, or replaces the one with the same id. Replaces the file if it was unreadable.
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
    try PrivateFile.write(encoder.encode(Contents(version: 1, rules: updated)), to: file)
    rules = updated
    loadProblem = nil
  }
}

@MainActor
final class PromptWatcher {
  private static func candidates(_ executablePath: String?) -> [FieldRule] {
    RuleStore.shared.active.filter { $0.matches(executable: executablePath) }
  }

  struct Inspection {
    let pid: pid_t
    let role: String?
    let subrole: String?
    let appName: String
    let candidates: [FieldRule]
    let stack: ProgramStack
    var inWebContent = false
    var containerRole: String?
    var textFieldCount = 0
    var dialogScanComplete = true
    var texts: [String] = []
    var match: FieldRule?
    var programs: [Fingerprint.Observed] = []

    var isSecure: Bool { AX.isSecureField(role: role, subrole: subrole) }

    // Each stage is also where `inspect(stopEarly:)` gives up, so both always agree.
    var placed: [FieldRule] {
      inWebContent ? [] : candidates.filter { $0.container == containerRole }
    }
    var scanOK: Bool { textFieldCount == 1 && dialogScanComplete }
    var recognized: [FieldRule] { placed.filter { matchesText($0) } }
    func matchesText(_ rule: FieldRule) -> Bool { texts.contains(where: rule.matches(text:)) }

    var rule: FieldRule? {
      guard let match, isSecure, scanOK, programs.count == match.stack.count else { return nil }
      return match
    }
    var isPinPrompt: Bool { rule != nil }
    var source: pid_t { rule == nil ? pid : stack.parentPID ?? pid }
  }

  var onPrompt: ((AXUIElement, Inspection) -> Void)?
  var isPaused = false
  private var running: Bool { fallback != nil }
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
    activation = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
    ) { [weak self] note in
      let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
      let pid = app?.processIdentifier
      MainActor.assumeIsolated { self?.follow(pid) }
    }
    let t = Timer.scheduledTimer(withTimeInterval: Self.recheckInterval, repeats: true) {
      [weak self] _ in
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
        Self.candidates(Proc.executablePath(pid)).isEmpty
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

  func recordFill(from source: pid_t) { lastFill = (source, Date()) }
  func forgetFills() { lastFill = nil }
  func filledRecently(_ source: pid_t) -> Bool {
    guard let last = lastFill, last.source == source else { return false }
    return Date().timeIntervalSince(last.at) < Self.repromptWindow
  }

  func tick() {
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
    markHandled(el)
    onPrompt?(el, info)
  }

  /// The app's name as it describes itself, so only fit to show: no line breaks, bounded length.
  static func displayName(_ name: String?, pid: pid_t) -> String {
    let name = FieldRule.normalize(name ?? "")
    return name.isEmpty ? "pid \(pid)" : AppDelegate.truncated(name, to: 60)
  }

  static func inspect(
    _ el: AXUIElement, kind: (role: String?, subrole: String?)? = nil,
    stopEarly: Bool = false
  ) -> Inspection? {
    guard let pid = AX.pid(of: el), pid != ownPID else { return nil }
    let app = NSRunningApplication(processIdentifier: pid)
    let exePath = Proc.executablePath(pid)
    let candidates = candidates(exePath)
    if stopEarly && candidates.isEmpty { return nil }
    let kind = kind ?? AX.roleAndSubrole(el)
    var info = Inspection(
      pid: pid,
      role: kind.role,
      subrole: kind.subrole,
      appName: displayName(app?.localizedName, pid: pid),
      candidates: candidates,
      stack: ProgramStack(pid: pid))

    var container: AXUIElement?
    var ancestor = AX.element(el, kAXParentAttribute)
    for _ in 0..<25 {
      guard let node = ancestor else { break }
      let (role, parent) = AX.roleAndParent(node)
      if role == "AXWebArea" {
        info.inWebContent = true
        if stopEarly { return nil }
      }
      if let role, FieldRule.containers.contains(role) {
        container = node
        info.containerRole = role
        break
      }
      ancestor = parent
    }
    if stopEarly && info.placed.isEmpty { return nil }

    var texts = AX.labels(el, role: kind.role)
    if let container {
      texts += AX.labels(container, role: info.containerRole)
      let maxNodes = 400
      var queue: [AXUIElement] = []
      func enqueue(_ children: [AXUIElement]) {
        let room = maxNodes - queue.count
        if children.count > room { info.dialogScanComplete = false }
        queue += children.prefix(room)
      }
      enqueue(AX.children(container))
      var head = 0
      while head < queue.count {
        if stopEarly && !info.dialogScanComplete { return nil }
        let node = queue[head]
        head += 1
        let role = AX.string(node, kAXRoleAttribute)
        if role == "AXWebArea" { continue }
        if role == kAXTextFieldRole || role == AX.secureTextFieldRole || role == kAXTextAreaRole {
          info.textFieldCount += 1
          if stopEarly && info.textFieldCount > 1 { return nil }
        }
        texts += AX.labels(node, role: role)
        if info.dialogScanComplete { enqueue(AX.children(node)) }
      }
    }
    if stopEarly && !info.scanOK { return nil }
    for text in texts.map(FieldRule.normalize) where !text.isEmpty && !info.texts.contains(text) {
      info.texts.append(text)
    }
    let recognized = info.recognized
    if stopEarly && recognized.isEmpty { return nil }

    info.match = recognized.first { $0.signaturesOK(info.stack) }
    guard info.match != nil else { return stopEarly ? nil : info }
    let observed = info.stack.programs.compactMap { Fingerprint.observe($0.probe) }
    if observed.count == info.stack.programs.count { info.programs = observed }
    return info
  }
}

/// The fields of a rule, shown as the accessory view of an alert.
@MainActor
final class RuleForm {
  let view: NSView
  let nameField = NSTextField()
  private let textField = NSComboBox()
  private let regexBox = NSButton(
    checkboxWithTitle: "Regular expression", target: nil, action: nil)
  private let rule: FieldRule
  private let seenTexts: [String]

  private static let fieldWidth: CGFloat = 340

  /// `seenTexts` are the texts of the dialog the rule is made from; empty when editing.
  init(_ rule: FieldRule, seenTexts: [String]) {
    self.rule = rule
    self.seenTexts = seenTexts

    nameField.stringValue = rule.name
    textField.stringValue = rule.text
    textField.addItems(withObjectValues: seenTexts)
    textField.completes = false
    regexBox.state = rule.isRegex ? .on : .off

    let stack = NSTextField(wrappingLabelWithString: Self.describe(rule.stack))
    stack.font = .monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
    stack.textColor = .secondaryLabelColor
    stack.lineBreakMode = .byCharWrapping
    stack.preferredMaxLayoutWidth = Self.fieldWidth

    func label(_ text: String) -> NSTextField { NSTextField(labelWithString: text) }
    let grid = NSGridView(views: [
      [label("Name:"), nameField],
      [label("Programs:"), stack],
      [label("Dialog text:"), textField],
      [NSGridCell.emptyContentView, regexBox],
    ])
    grid.rowSpacing = 8
    grid.columnSpacing = 8
    grid.rowAlignment = .firstBaseline
    grid.column(at: 0).xPlacement = .trailing
    grid.column(at: 1).width = Self.fieldWidth
    for field in [nameField, textField] {
      field.widthAnchor.constraint(equalToConstant: Self.fieldWidth).isActive = true
    }
    grid.frame.size = grid.fittingSize
    view = grid
  }

  var edited: FieldRule {
    var new = rule
    new.name = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    new.text = textField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
    new.isRegex = regexBox.state == .on
    return new
  }

  var problem: String? {
    let new = edited
    if let problem = new.problem { return problem }
    if !seenTexts.isEmpty, !seenTexts.contains(where: new.matches(text:)) {
      return "The dialog text doesn’t match the dialog this rule is made from."
    }
    return nil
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

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  var statusItem: NSStatusItem!
  let watcher = PromptWatcher()
  /// Replaced by tests, which can't click alerts or use Touch ID.
  var runModal: (NSAlert) -> NSApplication.ModalResponse = { $0.runModal() }
  var unlockPIN: (String) async throws -> (pin: [UInt8], session: PinVault.Session) =
    PinVault.unlock(reason:)
  var busy = false {
    didSet {
      watcher.isPaused = busy
      updateStatusIcon()
    }
  }
  var focusWait: FocusWait?
  /// The field Add Rule and Type PIN act on; tests replace it so the runner's desktop doesn't matter.
  var focusedElement: () -> AXUIElement? = AX.focusedElement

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

    Typer.isTrusted(prompt: true)
    if !PinVault.isSet {
      DispatchQueue.main.async { self.setPIN() }
    }
  }

  /// Never visible in a menu-bar app, but it makes ⌘C, ⌘V and so on work in dialogs.
  static func editMenu() -> NSMenu {
    let edit = NSMenu(title: "Edit")
    edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
    edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    edit.addItem(
      withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
    let main = NSMenu()
    main.addItem(NSMenuItem())
    main.items[0].submenu = edit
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

  enum Status { case busy, noPIN, autoOff, ready }

  var status: Status {
    busy ? .busy : !PinVault.isSet ? .noPIN : !autoDetect ? .autoOff : .ready
  }

  var statusText: String {
    switch status {
    case .busy: "Waiting for Touch ID…"
    case .noPIN: "No PIN stored"
    case .autoOff: "Auto-detect off"
    case .ready: "Ready"
    }
  }

  func updateStatusIcon() {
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
    RuleStore.shared.reload()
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
        subtitle: Self.ruleCount(RuleStore.shared.active.count), on: autoDetect))
    let rules = item("Rules", nil, symbol: "list.bullet")
    rules.submenu = rulesMenu()
    menu.addItem(rules)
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
    menu.addItem(.separator())
    let quit = item(
      "Quit", #selector(NSApplication.terminate(_:)), symbol: "xmark.circle", key: "q")
    quit.target = NSApp
    menu.addItem(quit)
  }

  static func ruleCount(_ count: Int) -> String {
    switch count {
    case 0: "No rules yet"
    case 1: "1 rule"
    default: "\(count) rules"
    }
  }

  /// `text` cut to at most `limit` characters, ending in "…" when cut.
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
        subtitle: "Click into the PIN field after choosing this", enabled: !busy))
    return menu
  }

  func statusRow() -> NSMenuItem {
    guard Typer.isTrusted(prompt: false) else {
      return item(
        "Grant \(Typer.permissionName()) Permission…", #selector(openAccessibility),
        symbol: "exclamationmark.triangle.fill",
        subtitle: "Privacy & Security; needed to fill the PIN")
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
      guard let el = self.focusedElement(), let info = PromptWatcher.inspect(el) else {
        self.showAlert(
          "No field to make a rule from",
          "Click into the PIN field within 3 seconds. TouchPIN also needs \(Typer.permissionName()) permission (Privacy & Security)."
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

  /// Returns whether the rule was saved. A new rule comes with the texts of its dialog.
  @discardableResult
  func showRule(_ rule: FieldRule, seenTexts: [String]? = nil) -> Bool {
    let isNew = seenTexts != nil
    let intro =
      "The PIN is filled when these programs show a dialog with this text. "
      + "You approve the rule when it is first used."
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
        do {
          try RuleStore.shared.delete(rule.id)
        } catch {
          showAlert("Could not delete the rule", error: error)
        }
        return false
      default:
        return false
      }
    }
  }

  func saveRule(_ rule: FieldRule) -> Bool {
    let store = RuleStore.shared
    store.reload()
    if let problem = store.loadProblem {
      guard
        confirm(
          "Replace the rules file?",
          "rules.json can’t be used. \(problem) Saving replaces it, and its rules are lost.",
          action: "Replace")
      else { return false }
    }
    do {
      try store.save(rule)
      return true
    } catch {
      showAlert("Could not save the rule", error: error)
      return false
    }
  }

  @objc func typePIN() {
    guard let el = focusedElement(), let info = PromptWatcher.inspect(el) else {
      showAlert(
        "No field to fill", "Click into the PIN field first, then choose Type PIN from the menu.")
      return
    }

    if info.isPinPrompt {
      guard okToFill(info) else { return }
      watcher.markHandled(el)
    } else {
      var why = "The focused field in \(info.appName) is not a recognized security-key PIN prompt."
      if info.inWebContent {
        why += " It is part of a web page."
      } else if !info.isSecure {
        why += " It is not a password field, so the PIN would be visible there."
      } else if let problem = info.stack.problem {
        why += " " + problem
      }
      if let path = info.stack.programs.first?.path { why += "\n\nProgram: \(path)" }
      guard
        confirm(
          "Type your PIN into this field?",
          why + """
            \n\nThe PIN will be typed as keystrokes (Return is not pressed). \
            Only continue if this really is your security key's PIN prompt.
            """,
          action: "Type PIN")
      else { return }
    }
    unlockAndType(info, target: el, reactivate: true)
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

  var clipboardPINChangeCount: Int?

  func applicationWillTerminate(_ notification: Notification) {
    let pb = NSPasteboard.general
    if let count = clipboardPINChangeCount, pb.changeCount == count { pb.clearContents() }
  }

  func canUnlock() -> Bool {
    guard !busy else { return false }
    guard PinVault.isSet else {
      setPIN()
      return false
    }
    return true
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
    let askedAgain = watcher.filledRecently(info.source)
    guard okToFill(info) else { return }
    unlockAndType(info, target: el, reactivate: askedAgain)
  }

  func okToFill(_ info: PromptWatcher.Inspection) -> Bool {
    !watcher.filledRecently(info.source) || confirmFillAgain(info.appName)
  }

  func confirmFillAgain(_ appName: String) -> Bool {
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

  func unlockAndType(
    _ info: PromptWatcher.Inspection, target: AXUIElement, reactivate: Bool
  ) {
    let prompt = info.isPinPrompt ? info : nil
    guard canUnlock() else { return }
    guard Typer.isTrusted(prompt: true) else { return }
    busy = true
    let reason = "type your security key PIN into \(info.rule?.name ?? info.appName)"
    Task { [weak self] in
      guard let self, case (var pin, let session)? = await self.unlock(reason: reason) else {
        return
      }
      var reactivate = reactivate
      if let prompt {
        switch self.approve(prompt, session: session) {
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
          if !Fingerprint.unchanged(prompt.programs) {
            outcome = .failed("A program behind the prompt changed after it was checked.")
          } else if Typer.hasText(target) {
            // Typing would add to it, and a wrong PIN uses up an attempt.
            outcome = .failed("The field already contains text. Clear it, then choose Type PIN.")
          } else {
            outcome = Typer.type(pin, into: target, pressReturn: ret)
          }
        } else {
          outcome = Typer.type(pin, into: target, pressReturn: false)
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

  enum Approval { case trusted, approved, declined }

  func approve(
    _ info: PromptWatcher.Inspection, session: PinVault.Session
  ) -> Approval {
    guard let rule = info.rule, let ruleEntry = rule.approval else { return .declined }
    let pending = session.untrusted([ruleEntry] + info.programs.map(\.program))
    guard !pending.isEmpty else { return .trusted }
    let rulePending = pending.contains { $0.program == ruleEntry }

    var text = pending.map { p, old -> String in
      if p == ruleEntry {
        return """
          Rule “\(rule.name)”: \(old == nil ? "not approved yet" : "CHANGED since you approved it")
          \(RuleForm.describe(rule.stack))
          dialog text \(rule.textSummary)
          """
      }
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
      \n\nA rule is new or changed only after you add or edit it. \
      If you didn't expect this, cancel: nothing will be filled.
      """
    let title =
      switch (rulePending, pending.count) {
      case (true, 1): "Trust this rule with your PIN?"
      case (true, _): "Trust this rule and its programs with your PIN?"
      case (false, 1): "Trust this program with your PIN?"
      case (false, _): "Trust these programs with your PIN?"
      }
    guard
      confirm(title, text, action: "Trust and Fill")
    else { return .declined }

    do {
      try PinVault.trust(
        pending.map(\.program), session: session,
        knownRules: Set(RuleStore.shared.rules.map(\.id)).union([rule.id]))
    } catch {
      showAlert("Could not save the trusted programs", error: error, hint: Self.nothingFilled)
      return .declined
    }
    return .approved
  }

  func report(_ error: Error) {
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
      guard runModal(alert) == .alertFirstButtonReturn else { return }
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

  @objc func openAccessibility() {
    Typer.isTrusted(prompt: true)
    if let url = URL(
      string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
    {
      NSWorkspace.shared.open(url)
    }
  }

  func makeAlert(_ title: String, _ text: String, buttons: [String] = []) -> NSAlert {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = text
    for b in buttons { a.addButton(withTitle: b) }
    NSApp.activate(ignoringOtherApps: true)
    return a
  }

  func confirm(_ title: String, _ text: String, action: String) -> Bool {
    runModal(makeAlert(title, text, buttons: ["Cancel", action])) == .alertSecondButtonReturn
  }

  private static let nothingFilled = "Nothing was filled."

  func showAlert(_ title: String, error: Error, hint: String? = nil) {
    let suggestion = (error as? LocalizedError)?.recoverySuggestion
    showAlert(
      title,
      [error.localizedDescription, suggestion, hint].compactMap { $0 }.joined(separator: "\n\n"))
  }

  func showAlert(_ title: String, _ text: String) {
    _ = runModal(makeAlert(title, text))
  }
}

/// Entry point called from the app target's `main.swift`.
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
