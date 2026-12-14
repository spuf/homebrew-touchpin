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
        guard let sealed = try AES.GCM.seal(Data(pin.utf8), using: key).combined else {
            throw VaultError.corrupt
        }

        let blob = Blob(version: 1,
                        seKey: seKey.dataRepresentation,
                        ephemeral: ephemeral.publicKey.rawRepresentation,
                        sealed: sealed)
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(blob).write(to: file, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    /// Shows the Touch ID prompt, then decrypts. Completion is called on a background queue.
    static func unlock(reason: String, completion: @escaping (Result<String, Error>) -> Void) {
        let blob: Blob
        do {
            guard let data = try? Data(contentsOf: file) else { throw VaultError.notSet }
            blob = try JSONDecoder().decode(Blob.self, from: data)
        } catch {
            completion(.failure(error)); return
        }

        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedCancelTitle = "Cancel"
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            guard ok else { completion(.failure(error ?? VaultError.corrupt)); return }
            do {
                // The already-authenticated context is reused, so there is no second prompt.
                let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                    dataRepresentation: blob.seKey, authenticationContext: context)
                let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: blob.ephemeral)
                let shared = try seKey.sharedSecretFromKeyAgreement(with: ephemeral)
                let key = derive(shared, ephemeral: ephemeral, se: seKey.publicKey)
                let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: blob.sealed), using: key)
                guard let pin = String(data: plain, encoding: .utf8) else { throw VaultError.corrupt }
                completion(.success(pin))
            } catch {
                completion(.failure(error))
            }
        }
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
