import CryptoKit
import Foundation
import Security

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
