import CryptoKit
import Foundation
import LocalAuthentication

enum PinVault {
  enum VaultError: LocalizedError {
    case noSecureEnclave, notSet, corrupt, accessControl, changed
    var errorDescription: String? {
      switch self {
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
    var trusted: Data?
  }

  struct Session: Sendable {
    var pin: [UInt8]
    let trusted: [Program]
    let trustedUnreadable: Bool
    fileprivate let trustKey: SymmetricKey
    fileprivate let blob: Blob
  }

  static let directory = URL.applicationSupportDirectory.appending(
    path: "TouchPIN", directoryHint: .isDirectory)
  static var file: URL { directory.appending(path: "pin.json") }

  static var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

  static func store(pin: String) throws {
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
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    do {
      try handle.write(contentsOf: data)
      try handle.synchronize()
      try handle.close()
      guard rename(tmp.path, file.path) == 0 else {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
      }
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

  static func unlock(reason: String) async throws -> Session {
    let blob = try JSONDecoder().decode(Blob.self, from: read())
    guard blob.version == 1 || blob.version == 2 else { throw VaultError.corrupt }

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
    return Session(
      pin: [UInt8](plain), trusted: trusted, trustedUnreadable: unreadable,
      trustKey: trustKey, blob: blob)
  }

  static func saveTrusted(_ list: [Program], session: Session) throws {
    let current = try JSONDecoder().decode(Blob.self, from: read())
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

  static func wipe(_ bytes: inout [UInt8]) {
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
