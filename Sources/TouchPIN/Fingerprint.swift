import CryptoKit
import Darwin
import Foundation
import Security

/// One program that takes part in a PIN prompt, identified by its path and a hash of its code.
struct Program: Codable, Hashable {
    /// "app" (Safari, osascript), "ssh" (the OpenSSH program that asked) or "script" (ssh-askpass).
    let kind: String
    let path: String
    /// Hex. For signed code the cdhash of the running process ("cdhash:…"), otherwise SHA-256 of the file ("sha256:…").
    let hash: String
    /// Human-readable info (signing identifier, version). Shown in alerts, not compared.
    let detail: String?

    var shortHash: String {
        guard let colon = hash.firstIndex(of: ":") else { return String(hash.prefix(12)) }
        return hash[..<colon] + ":" + hash[hash.index(after: colon)...].prefix(12)
    }
}

enum Fingerprint {
    /// How to (re)compute one program's fingerprint, so it can be checked again right before filling.
    enum Probe: Equatable {
        case process(pid: pid_t, kind: String)
        /// The script `argument` run by the process `pid` (a relative path is resolved against its cwd).
        case script(argument: String, pid: pid_t)
    }

    struct Observed {
        let probe: Probe
        let program: Program
    }

    static func observe(_ probe: Probe) -> Observed? {
        compute(probe).map { Observed(probe: probe, program: $0) }
    }

    static func compute(_ probe: Probe) -> Program? {
        switch probe {
        case .process(let pid, let kind): return ofProcess(pid, kind: kind)
        case .script(let argument, let pid): return ofScript(argument, pid: pid)
        }
    }

    /// The running process: the cdhash of its code if it is validly signed (the running code must still
    /// match the file on disk), else SHA-256 of its executable file.
    static func ofProcess(_ pid: pid_t, kind: String) -> Program? {
        guard let path = PromptWatcher.executablePath(pid) else { return nil }
        var code: SecCode?
        let attrs = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        if SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code {
            let validity = SecCodeCheckValidity(code, [], nil)
            if validity == errSecSuccess {
                var info: CFDictionary?
                // A SecCode may be passed where a SecStaticCode is expected.
                let staticCode = unsafeBitCast(code, to: SecStaticCode.self)
                if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
                    == errSecSuccess,
                   let dict = info as? [String: Any],
                   let cdhash = dict[kSecCodeInfoUnique as String] as? Data {
                    return Program(kind: kind, path: path, hash: "cdhash:" + hex(cdhash),
                                   detail: detail(dict))
                }
                return nil
            }
            // Signed but no longer valid (e.g. the file was replaced while it runs): refuse.
            if validity != errSecCSUnsigned { return nil }
        }
        guard let digest = sha256(ofFile: path, maxSize: 512 * 1024 * 1024) else { return nil }
        return Program(kind: kind, path: path, hash: "sha256:" + digest, detail: "unsigned")
    }

    /// SHA-256 of a script file run by `pid`.
    static func ofScript(_ argument: String, pid: pid_t) -> Program? {
        var path = argument
        if !path.hasPrefix("/") {
            guard let cwd = currentDirectory(pid) else { return nil }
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
           let version = plist["CFBundleShortVersionString"] as? String {
            parts.append("version \(version)")
        }
        if dict[kSecCodeInfoTeamIdentifier as String] == nil,
           let flags = dict[kSecCodeInfoFlags as String] as? UInt32, flags & 0x2 != 0 {   // kSecCodeSignatureAdhoc
            parts.append("ad-hoc signed")
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }

    /// Working directory of a process (same user only).
    static func currentDirectory(_ pid: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { buf in
            let s = String(decoding: buf.prefix { $0 != 0 }, as: UTF8.self)
            return s.isEmpty ? nil : s
        }
    }

    /// SHA-256 of a regular file (no symlink at the last component), nil if larger than `maxSize`.
    static func sha256(ofFile path: String, maxSize: Int) -> String? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size <= maxSize else { return nil }
        var hasher = SHA256()
        while true {
            let chunk: Data?
            do { chunk = try handle.read(upToCount: 1 << 20) } catch { return nil }
            guard let chunk, !chunk.isEmpty else { break }   // nil or empty = end of file
            hasher.update(data: chunk)
        }
        return hex(Data(hasher.finalize()))
    }

    static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
