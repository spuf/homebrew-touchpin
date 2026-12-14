import Foundation
import CryptoKit
import LocalAuthentication

/// Stores the PIN encrypted to a Secure Enclave key that can only be used after Touch ID.
///
/// - A P-256 key is created inside the Secure Enclave with `.biometryCurrentSet`
///   (enrolling or removing a fingerprint permanently invalidates it).
/// - The PIN is encrypted with ECDH(ephemeral key, SE key) → HKDF-SHA256 → AES-GCM.
/// - On disk there is only the SE key *handle* (useless on any other Mac / without Touch ID),
///   the ephemeral public key and the ciphertext. No entitlements or Apple developer team needed.
enum PinVault {
    enum VaultError: LocalizedError {
        case noSecureEnclave, notSet, corrupt, accessControl
        var errorDescription: String? {
            switch self {
            case .noSecureEnclave: return "This Mac has no Secure Enclave / Touch ID."
            case .notSet: return "No PIN stored yet."
            case .corrupt: return "Stored PIN data is unreadable. Set the PIN again."
            case .accessControl: return "Could not create Touch ID access control."
            }
        }
    }

    private struct Blob: Codable {
        let version: Int
        let seKey: Data       // Secure Enclave key handle (dataRepresentation)
        let ephemeral: Data   // ephemeral public key, raw
        let sealed: Data      // AES-GCM combined (nonce + ciphertext + tag)
    }

    static let directory: URL = FileManager.default
        .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("TouchPIN", isDirectory: true)
    static var file: URL { directory.appendingPathComponent("pin.json") }

    static var isSet: Bool { FileManager.default.fileExists(atPath: file.path) }

    static func store(pin: String) throws {
        var bytes = Data(pin.utf8)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard SecureEnclave.isAvailable else { throw VaultError.noSecureEnclave }
        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &cfError
        ) else {
            if let e = cfError?.takeRetainedValue() { throw e as Error }
            throw VaultError.accessControl
        }

        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: seKey.publicKey)
        let key = derive(shared, ephemeral: ephemeral.publicKey, se: seKey.publicKey)
        guard let sealed = try AES.GCM.seal(bytes, using: key).combined else {
            throw VaultError.corrupt
        }

        let blob = Blob(version: 1,
                        seKey: seKey.dataRepresentation,
                        ephemeral: ephemeral.publicKey.rawRepresentation,
                        sealed: sealed)
        try write(JSONEncoder().encode(blob))
    }

    /// Writes the blob with mode 600 from the first byte, then renames it into place atomically.
    private static func write(_ data: Data) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        // Enforce 700 even if the directory already existed.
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

    /// Reads pin.json only if it is a regular file owned by this user (no symlinks).
    private static func read() throws -> Data {
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            if errno == ENOENT { throw VaultError.notSet }
            throw VaultError.corrupt
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == getuid() else {
            throw VaultError.corrupt
        }
        return try handle.readToEnd() ?? Data()
    }

    /// Shows the Touch ID prompt, then decrypts. Completion is called on a background queue.
    /// The PIN is returned as bytes so the caller can wipe it with `wipe(_:)` once it is used.
    static func unlock(reason: String, completion: @escaping (Result<[UInt8], Error>) -> Void) {
        let blob: Blob
        do {
            blob = try JSONDecoder().decode(Blob.self, from: read())
            guard blob.version == 1 else { throw VaultError.corrupt }
        } catch {
            completion(.failure(error)); return
        }

        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedCancelTitle = "Cancel"
        context.localizedFallbackTitle = ""   // no "Enter Password" button: only Touch ID unlocks the key
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            defer { context.invalidate() }
            guard ok else { completion(.failure(error ?? VaultError.corrupt)); return }
            do {
                // The already-authenticated context is reused, so there is no second prompt.
                let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                    dataRepresentation: blob.seKey, authenticationContext: context)
                let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: blob.ephemeral)
                let shared = try seKey.sharedSecretFromKeyAgreement(with: ephemeral)
                let key = derive(shared, ephemeral: ephemeral, se: seKey.publicKey)
                var plain = try AES.GCM.open(AES.GCM.SealedBox(combined: blob.sealed), using: key)
                defer { plain.resetBytes(in: 0..<plain.count) }
                // The bytes were written from a String and are authenticated by AES-GCM, so they are
                // valid UTF-8; Typer still refuses to fill anything it can't decode.
                guard !plain.isEmpty else { throw VaultError.corrupt }
                completion(.success([UInt8](plain)))
            } catch {
                completion(.failure(error))
            }
        }
    }

    /// Overwrites the PIN bytes in place.
    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress { _ = memset_s(base, buf.count, 0, buf.count) }
        }
        bytes.removeAll()
    }

    static func remove() throws {
        if isSet { try FileManager.default.removeItem(at: file) }
    }

    private static func derive(_ shared: SharedSecret,
                               ephemeral: P256.KeyAgreement.PublicKey,
                               se: P256.KeyAgreement.PublicKey) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data("TouchPIN v1".utf8),
            sharedInfo: ephemeral.rawRepresentation + se.rawRepresentation,
            outputByteCount: 32)
    }
}
