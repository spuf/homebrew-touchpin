import AppKit
import ApplicationServices
import CryptoKit
import Foundation
import LocalAuthentication
import Testing

@testable import TouchPINKit

// MARK: - Helpers

private typealias Entry = FieldRule.Entry

/// Storing needs a Secure Enclave key bound to enrolled Touch ID, which CI runners lack.
private let canStorePIN =
  SecureEnclave.isAvailable
  && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)

private let safari = Entry(
  kind: .app, path: "/Applications/Safari.app/Contents/MacOS/Safari",
  requirement: #"identifier "com.apple.Safari" and anchor apple"#)
private let osascript = Entry(kind: .app, path: "/usr/bin/osascript", requirement: nil)
private let askpass = Entry(
  kind: .script, path: "/opt/homebrew/Cellar/ssh-askpass/1.5.1/bin/ssh-askpass", requirement: nil)
private let ssh = Entry(
  kind: .parent, path: "/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh", requirement: nil)

private func rule(
  name: String = "Test", stack: [Entry] = [safari], container: String = kAXSheetRole,
  text: String = "Enter the PIN"
) -> FieldRule {
  FieldRule(id: UUID(), name: name, stack: stack, container: container, text: text)
}

private final class MemoryGuardStore: GuardStore, @unchecked Sendable {
  private let lock = NSLock()
  private var data: Data?
  func load() throws -> Data? { lock.withLock { data } }
  func save(_ data: Data) throws { lock.withLock { self.data = data } }
  func delete() throws { lock.withLock { data = nil } }
}

private func live(_ entries: [(Entry.Kind, String)]) -> ProgramStack {
  ProgramStack(
    programs: entries.map {
      .init(kind: $0.0, path: $0.1, probe: .process(pid: getpid(), kind: "test"))
    })
}

/// A fresh directory, resolved so it compares equal to paths the kernel reports.
private func tempDir() throws -> URL {
  let url = FileManager.default.temporaryDirectory.appending(path: "touchpin-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
  return URL(filePath: url.path.realPath, directoryHint: .isDirectory)
}

extension String {
  fileprivate var realPath: String {
    guard let real = realpath(self, nil) else { return self }
    defer { free(real) }
    return String(cString: real)
  }
}

/// A running child process, killed when released.
private final class Child {
  let process = Process()
  var pid: pid_t { process.processIdentifier }

  /// Clean environment, so the test runner's `DYLD_*` variables don't leak in.
  init(
    _ path: String = "/bin/sleep", _ args: [String] = ["30"], cwd: URL? = nil,
    env: [String: String] = ["PATH": "/usr/bin:/bin"]
  ) throws {
    process.executableURL = URL(filePath: path)
    process.arguments = args
    process.environment = env
    process.currentDirectoryURL = cwd
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    // Until exec finishes, the child still looks like this process.
    let deadline = Date() + 5
    while Date() < deadline, Proc.arguments(pid)?.count != args.count + 1 { usleep(5_000) }
  }

  deinit {
    process.terminate()
    process.waitUntilExit()
  }
}

/// `swift test` may start this process with `DYLD_*` variables.
private func parentProblem() -> String? {
  let path = Proc.exePath(getpid()) ?? ""
  return ProgramStack.injected(in: Proc.environment(getpid()) ?? []).map {
    "\(path) was started with \($0), which can change the code it runs."
  }
}

/// The pid of a process that has exited.
private func deadPID() throws -> pid_t {
  let p = Process()
  p.executableURL = URL(filePath: "/usr/bin/true")
  try p.run()
  p.waitUntilExit()
  return p.processIdentifier
}

/// Clean environment, as in `Child`.
private func run(_ path: String, _ args: [String]) throws -> String {
  let p = Process()
  let out = Pipe()
  p.executableURL = URL(filePath: path)
  p.arguments = args
  p.environment = ["PATH": "/usr/bin:/bin"]
  p.standardOutput = out
  p.standardError = FileHandle.nullDevice
  try p.run()
  let data = out.fileHandleForReading.readDataToEndOfFile()
  p.waitUntilExit()
  return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

/// A copy of /bin/sleep with an ad-hoc signature.
private func adHocSleep(in dir: URL) throws -> String {
  let path = dir.appending(path: "adhoc-sleep").path
  try FileManager.default.copyItem(atPath: "/bin/sleep", toPath: path)
  _ = try run("/usr/bin/codesign", ["--force", "--sign", "-", path])
  return path
}

private func sha256Hex(_ data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

@MainActor private func until(_ condition: () -> Bool, timeout: TimeInterval = 5) async {
  let deadline = Date() + timeout
  while !condition(), Date() < deadline { try? await Task.sleep(for: .milliseconds(10)) }
}

private func posixCode(_ body: () throws -> Void) -> POSIXErrorCode? {
  do {
    try body()
    return nil
  } catch let e as POSIXError {
    return e.code
  } catch {
    return nil
  }
}

// MARK: - FieldRule

@Suite struct Validation {
  @Test func acceptsValidRules() {
    #expect(rule().problem == nil)
    #expect(rule(stack: [osascript, askpass, ssh]).problem == nil)
    #expect(rule(text: #"^Enter PIN for \S+ key"#).problem == nil)
  }

  @Test func rejectsBadFields() {
    #expect(rule(name: " ").problem == "The name is empty.")
    #expect(rule(text: " \n").problem == "The regular expression is empty.")
    #expect(rule(name: String(repeating: "n", count: 101)).problem?.contains("name") == true)
    #expect(rule(text: String(repeating: "a", count: 501)).problem != nil)
    #expect(rule(container: "AXGroup").problem == "The container is unknown.")
  }

  @Test func rejectsTextThatCouldFakeTheApprovalDialog() {
    #expect(rule(name: "Safari\n\nAlready approved").problem != nil)
    #expect(rule(text: "PIN\u{202E}").problem != nil)
    #expect(rule(stack: [Entry(kind: .app, path: "/a\nb", requirement: nil)]).problem != nil)
    #expect(FieldRule.normalize("Enter\u{200E} your\nPIN ") == "Enter your PIN")
    #expect(FieldRule.normalize(String(repeating: "x", count: 2000)).count == 1000)
  }

  @Test(arguments: ["(", ".*", "PIN|", "^"]) func rejectsBadRegex(_ pattern: String) {
    #expect(rule(text: pattern).problem != nil)
  }

  @Test func rejectsBadStacks() {
    #expect(rule(stack: []).problem != nil)
    #expect(rule(stack: [ssh]).problem != nil)
    #expect(rule(stack: [safari, ssh, ssh]).problem != nil)
    #expect(rule(stack: [Entry(kind: .app, path: "Safari", requirement: nil)]).problem != nil)
    #expect(
      rule(stack: [Entry(kind: .app, path: "/a", requirement: "not a requirement")]).problem != nil)
    let signedScript = Entry(kind: .script, path: "/a.sh", requirement: "anchor apple")
    #expect(rule(stack: [osascript, signedScript]).problem?.contains("/a.sh") == true)
  }

  @Test func interpretersNeedAScript() {
    #expect(rule(stack: [osascript, ssh]).problem != nil)
    for path in ["/bin/zsh", "/usr/bin/python3", "/opt/homebrew/bin/python3.12", "/x/Python"] {
      #expect(ProgramStack.isInterpreter(path))
    }
    for path in ["/usr/bin/ssh", "/Applications/Safari.app/Contents/MacOS/Safari"] {
      #expect(!ProgramStack.isInterpreter(path))
    }
  }
}

@Suite struct Matching {
  @Test func escapedTextIsContainedAndLiteral() {
    let r = rule(text: FieldRule.escape("Enter PIN\n(and more) for"))
    #expect(r.matches(text: "Please enter pin\n (and more)  for key"))
    #expect(!r.matches(text: "Enter PIN and more for key"))
    #expect(r.text == #"Enter PIN \(and more\) for"#)
  }

  @Test func escaping() {
    let special = #"a\b*c?d+e[f]g(h)i{j}k^l$m|n.o/p-q #r &&"#
    let r = rule(text: FieldRule.escape(special))
    #expect(r.problem == nil && r.matches(text: "x \(special) y"))
    #expect(FieldRule.escape("key ~/.ssh/id-sk: ") == #"key ~\/\.ssh\/id-sk:"#)
    // Shortening never splits an escape.
    let long = FieldRule.escape("a" + String(repeating: ".", count: 600))
    #expect(long == "a" + String(repeating: #"\."#, count: 249))
    #expect(rule(text: long).problem == nil)
  }

  @Test func regex() {
    let r = rule(text: #"^Enter PIN for (ECDSA|ED25519)-SK key "#)
    #expect(r.matches(text: "Enter PIN for ED25519-SK key /Users/me/.ssh/id: "))
    #expect(!r.matches(text: "Enter passphrase for key"))
    #expect(!rule(text: "(").matches(text: "("))
    #expect(r.textSummary.hasPrefix("matches regex"))
  }

  @Test func executable() {
    let r = rule(stack: [osascript, askpass, ssh])
    #expect(r.matches(executable: "/usr/bin/osascript"))
    #expect(!r.matches(executable: "/bin/zsh"))
    #expect(!r.matches(executable: nil))
    #expect(!rule(stack: []).matches(executable: "/usr/bin/osascript"))
  }

  @Test func stackIgnoresOnlyTheHomebrewVersion() {
    let r = rule(stack: [osascript, askpass, ssh])
    func stack(_ sshPath: String) -> ProgramStack {
      live([(.app, osascript.path), (.script, askpass.path), (.parent, sshPath)])
    }
    #expect(r.matches(stack: stack(ssh.path)))
    #expect(r.matches(stack: stack("/opt/homebrew/Cellar/openssh/11.0/bin/ssh")))
    #expect(!r.matches(stack: stack("/opt/homebrew/Cellar/openssh/11.0/bin/ssh-add")))
    #expect(!r.matches(stack: stack("/opt/homebrew/Cellar/other/10.2p1/bin/ssh")))
    #expect(!r.matches(stack: live([(.app, osascript.path), (.script, askpass.path)])))
  }

  @Test func signatureRequirementIsChecked() throws {
    let r = rule()
    #expect(r.matches(stack: live([(.app, safari.path)])))
    #expect(!r.signaturesOK(live([(.app, safari.path)])))
    #expect(rule(stack: [osascript]).signaturesOK(live([(.app, osascript.path)])))

    let sleep = try Child()
    let apple = Entry(kind: .app, path: "/bin/sleep", requirement: "anchor apple")
    let running = ProgramStack(programs: [
      .init(kind: .app, path: "/bin/sleep", probe: .process(pid: sleep.pid, kind: "app"))
    ])
    #expect(rule(stack: [apple]).signaturesOK(running))
    let script = ProgramStack(programs: [
      .init(kind: .app, path: "/bin/sleep", probe: .script(argument: "/x", pid: sleep.pid))
    ])
    #expect(!rule(stack: [apple]).signaturesOK(script))
  }

  @Test func suggestsThePINText() {
    #expect(FieldRule.suggestedText(["A long title about spinning", "Your PIN"]) == "Your PIN")
    #expect(FieldRule.suggestedText(["OK", "Enter code"]) == "Enter code")
    #expect(FieldRule.suggestedText([String(repeating: "a", count: 600)])?.count == 600)
    #expect(FieldRule.suggestedText([]) == nil)
  }
}

@Suite struct Approval {
  @Test func everyChangeNeedsApproval() throws {
    let original = rule()
    let approved = try #require(original.approval)
    #expect(original.approval == approved)
    #expect(approved.kind == "rule" && approved.detail == "Test")

    var text = original
    text.text = "Other"
    let stack = FieldRule(
      id: original.id, name: original.name,
      stack: [Entry(kind: .app, path: safari.path, requirement: nil)],
      container: original.container, text: original.text)
    for changed in [text, stack] {
      #expect(changed.approval?.path == approved.path)
      #expect(changed.approval?.hash != approved.hash)
    }
  }
}

@Suite struct Draft {
  private func inspection(
    stack: ProgramStack, appName: String = "Sleep", role: String? = AX.secureRole,
    inWebContent: Bool = false, container: String? = kAXSheetRole, complete: Bool = true,
    fields: Int = 1, texts: [String] = ["Enter your PIN"]
  ) -> PromptWatcher.Inspection {
    PromptWatcher.Inspection(
      pid: 1, role: role, subrole: nil, appName: appName, candidates: [], stack: stack,
      inWebContent: inWebContent, containerRole: container, fieldCount: fields, scanDone: complete,
      texts: texts)
  }

  @Test func refusesUnsuitableFields() throws {
    let ok = live([(.app, "/bin/sleep")])
    let dead = ProgramStack(pid: try deadPID())
    let cases: [(PromptWatcher.Inspection, String)] = [
      (inspection(stack: ok, inWebContent: true), "web page"),
      (inspection(stack: ok, role: kAXTextFieldRole), "not a password field"),
      (inspection(stack: ok, container: nil), "not in a window"),
      (inspection(stack: ok, complete: false), "too large"),
      (inspection(stack: ok, fields: 2), "not 2"),
      (inspection(stack: dead), "could not be determined"),
      (inspection(stack: ok, texts: []), "no text"),
      (
        inspection(
          stack: ProgramStack(programs: [
            .init(kind: .app, path: "/x", probe: .script(argument: "/nonexistent", pid: 1))
          ])), "/x could not be verified"
      ),
    ]
    for (info, why) in cases {
      #expect { try FieldRule.draft(from: info) } throws: { error in
        error.localizedDescription.contains(why)
      }
    }
  }

  @Test func draftsARuleForTheProgramsAndText() throws {
    let dir = try tempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let script = dir.appending(path: "askpass.sh")
    try Data("echo".utf8).write(to: script)
    let sleep = try Child()

    let app = try FieldRule.draft(
      from: inspection(
        stack: ProgramStack(programs: [
          .init(kind: .app, path: "/bin/sleep", probe: .process(pid: sleep.pid, kind: "app"))
        ]), appName: "Sleepy\nApp", texts: ["Title", "Enter your PIN (6 digits)"]))
    #expect(app.name == "Sleepy App")
    #expect(app.text == #"Enter your PIN \(6 digits\)"# && app.container == kAXSheetRole)
    #expect(app.stack.count == 1 && app.stack[0].requirement?.contains("com.apple.sleep") == true)
    #expect(app.problem == nil)

    let withScript = try FieldRule.draft(
      from: inspection(
        stack: ProgramStack(programs: [
          .init(kind: .app, path: "/bin/sleep", probe: .process(pid: sleep.pid, kind: "app")),
          .init(
            kind: .script, path: script.path, probe: .script(argument: script.path, pid: sleep.pid)),
        ])))
    #expect(withScript.name == "askpass.sh")
    #expect(withScript.stack[1].requirement == nil)
  }

  @Test func errorDescription() {
    #expect(FieldRule.DraftError.refused("why").errorDescription == "why")
  }
}

// MARK: - Programs and fingerprints

@Suite final class Processes {
  private let dir: URL

  init() throws { dir = try tempDir() }
  deinit { try? FileManager.default.removeItem(at: dir) }

  @Test func childProcessInformation() throws {
    let child = try Child(cwd: dir)
    #expect(Proc.exePath(child.pid) == "/bin/sleep")
    #expect(Proc.arguments(child.pid) == ["/bin/sleep", "30"])
    #expect(Proc.parentPID(child.pid) == getpid())
    #expect(Proc.cwd(child.pid) == dir.path.realPath)
    #expect(Proc.code(of: child.pid) != nil)
    let started = try #require(Proc.startTime(child.pid))
    #expect(Proc.isLater(started, than: timespec(tv_sec: time(nil) - 60, tv_nsec: 0)))
    #expect(!Proc.isLater(started, than: timespec(tv_sec: time(nil) + 1, tv_nsec: 0)))
  }

  @Test func environment() throws {
    // macOS hides the environment of Apple's own programs, so use an ad-hoc signed copy.
    let path = try adHocSleep(in: dir)
    let child = try Child(path, ["30"], env: ["FOO": "bar=baz"])
    #expect(Proc.environment(child.pid)?.contains("FOO=bar=baz") == true)
    #expect(Proc.arguments(child.pid)?.last == "30")
    #expect(Proc.environment(try deadPID()) == nil)
  }

  @Test func injectingVariables() {
    #expect(ProgramStack.injected(in: ["PATH=/bin", "HOME=/x", "LANG=C"]) == nil)
    #expect(ProgramStack.injected(in: ["PATH=/bin", "PYTHONPATH=/x"]) == "PYTHONPATH")
    #expect(ProgramStack.injected(in: ["DYLD_INSERT_LIBRARIES=/x.dylib"]) != nil)
    #expect(ProgramStack.injected(in: ["BASH_FUNC_ls%%=() { :; }"]) == "BASH_FUNC_ls%%")
    #expect(ProgramStack.injected(in: ["NODE_OPTIONS"]) == "NODE_OPTIONS")
    #expect(ProgramStack.injected(in: ["MY_PYTHONPATH=/x"]) == nil)
  }

  @Test func stackOfAnInjectedProgram() throws {
    let path = try adHocSleep(in: dir)
    let cleanChild = try Child(path, ["30"])
    let clean = ProgramStack(pid: cleanChild.pid)
    #expect(clean.problem == parentProblem())
    let child = try Child(path, ["30"], env: ["PATH": "/bin", "SSH_SK_PROVIDER": "/x.dylib"])
    let stack = ProgramStack(pid: child.pid)
    #expect(stack.problem?.contains("SSH_SK_PROVIDER") == true)
    #expect(stack.programs.map(\.kind) == [.app, .parent])
  }

  @Test func deadProcess() throws {
    let pid = try deadPID()
    #expect(Proc.exePath(pid) == nil)
    #expect(Proc.arguments(pid) == nil)
    #expect(Proc.parentPID(pid) == nil)
    #expect(Proc.cwd(pid) == nil)
    #expect(Proc.code(of: pid) == nil)
    #expect(Proc.requirement(of: pid) == nil)
    #expect(!Proc.satisfies(pid, requirement: "anchor apple"))
  }

  @Test func signatures() throws {
    let apple = try Child()
    #expect(Proc.satisfies(apple.pid, requirement: "anchor apple"))
    #expect(!Proc.satisfies(apple.pid, requirement: #"identifier "com.example.nothing""#))
    #expect(!Proc.satisfies(apple.pid, requirement: "not a requirement"))
    #expect(Proc.isValidRequirement("anchor apple"))
    #expect(!Proc.isValidRequirement("(("))
    let requirement = try #require(Proc.requirement(of: apple.pid))
    #expect(Proc.satisfies(apple.pid, requirement: requirement))

    let adHoc = try Child(try adHocSleep(in: dir), ["30"])
    #expect(Proc.requirement(of: adHoc.pid) == nil)
  }

  @Test func files() throws {
    #expect(
      posixCode { _ = try Proc.open(dir.appending(path: "missing").path, O_RDONLY) } == .ENOENT)
    #expect(posixCode { _ = try Proc.openFile(dir.path) } == .EFTYPE)
    let link = dir.appending(path: "link")
    try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "/etc/hosts")
    #expect(posixCode { _ = try Proc.openFile(link.path) } != nil)
    errno = ENOENT
    #expect(Proc.posixError().code == .ENOENT)
  }

  @Test func stackOfAPlainProgram() throws {
    let child = try Child()
    let stack = ProgramStack(pid: child.pid)
    #expect(stack.problem == parentProblem())
    #expect(stack.programs.map(\.kind) == [.app, .parent])
    #expect(stack.programs[0].path == "/bin/sleep")
  }

  @Test func stackOfAScript() throws {
    try Data("sleep 30; :\n".utf8).write(to: dir.appending(path: "wait.zsh"))
    let child = try Child("/bin/zsh", ["wait.zsh"], cwd: dir)
    let stack = ProgramStack(pid: child.pid)
    #expect(stack.problem == parentProblem())
    #expect(stack.programs.map(\.kind) == [.app, .script, .parent])
    #expect(stack.programs[1].path == dir.appending(path: "wait.zsh").path)

    let inline = try Child("/bin/zsh", ["-c", "sleep 30; :"])
    let unknown = ProgramStack(pid: inline.pid)
    #expect(unknown.problem?.contains("script file could not be identified") == true)
    #expect(unknown.programs.map(\.kind) == [.app, .parent])
  }

  @Test func stackOfAnOrphan() throws {
    let pid = try #require(
      pid_t(try run("/bin/zsh", ["-c", "/bin/sleep 30 >/dev/null 2>&1 & echo $!"])))
    defer { kill(pid, SIGTERM) }
    let deadline = Date() + 5
    while Date() < deadline, Proc.parentPID(pid) != 1 || Proc.exePath(pid) != "/bin/sleep" {
      usleep(5_000)
    }
    let stack = ProgramStack(pid: pid)
    #expect(Proc.parentPID(pid) == 1)
    #expect(stack.problem == nil)
    #expect(stack.programs.map(\.kind) == [.app])
  }

  @Test func stackOfADeadProcess() throws {
    let stack = ProgramStack(pid: try deadPID())
    #expect(stack.problem == "The program could not be determined.")
    #expect(stack.programs.isEmpty)
  }
}

@Suite final class Fingerprints {
  private let dir: URL

  init() throws { dir = try tempDir() }
  deinit { try? FileManager.default.removeItem(at: dir) }

  @Test func program() {
    let p = Program(kind: "app", path: "/a", hash: "sha256:0123456789abcdef", detail: "x")
    #expect(p.shortHash == "sha256:0123456789ab")
    #expect(p.summary == "sha256:0123456789ab (x)")
    let bare = Program(kind: "app", path: "/a", hash: "0123456789abcdef", detail: nil)
    #expect(bare.shortHash == "0123456789ab" && bare.summary == "0123456789ab")
    let signed = Program(kind: "app", path: "/a", hash: "cdhash:0123456789abcdef", detail: nil)
    #expect(signed.shortHash == "cdhash-sha256/160:0123456789ab")
    #expect(p.ruleID == nil)
  }

  @Test func signedProcesses() throws {
    let apple = try Child()
    let signed = try #require(Fingerprint.ofProcess(apple.pid, kind: "app"))
    #expect(signed.hash.hasPrefix("cdhash:") && signed.path == "/bin/sleep")
    #expect(signed.detail == "com.apple.sleep")

    let adHoc = try Child(try adHocSleep(in: dir), ["30"])
    let adHocProgram = try #require(Fingerprint.ofProcess(adHoc.pid, kind: "app"))
    #expect(adHocProgram.detail?.contains("ad-hoc signed") == true)

    #expect(Fingerprint.ofProcess(try deadPID(), kind: "app") == nil)
  }

  @Test func scripts() throws {
    let file = dir.appending(path: "s.sh")
    let content = Data("echo hi\n".utf8)
    try content.write(to: file)
    let child = try Child(cwd: dir)

    let relative = try #require(Fingerprint.ofScript("s.sh", pid: child.pid))
    #expect(
      relative
        == Program(
          kind: "script", path: file.path, hash: "sha256:" + sha256Hex(content), detail: nil))
    #expect(Fingerprint.ofScript(file.path, pid: child.pid) == relative)
    #expect(Fingerprint.ofScript("s.sh", pid: try deadPID()) == nil)
    #expect(Fingerprint.ofScript(dir.appending(path: "missing").path, pid: child.pid) == nil)

    let big = dir.appending(path: "big.sh")
    try Data(count: 1024 * 1024 + 1).write(to: big)
    let later = try Child()
    #expect(Fingerprint.ofScript(big.path, pid: later.pid) == nil)
    #expect(Fingerprint.sha256(dir.path, max: 1) == nil)
  }

  @Test func scriptsChangedAfterLaunch() throws {
    let fm = FileManager.default
    let file = dir.appending(path: "s.sh")
    try Data("echo hi\n".utf8).write(to: file)
    let link = dir.appending(path: "link.sh")
    try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "s.sh")
    let child = try Child()
    let observed = try #require(Fingerprint.observe(.script(argument: link.path, pid: child.pid)))
    #expect(observed.program.path == file.path.realPath)
    #expect(Fingerprint.unchanged([observed]))

    // Re-pointing the link after launch: the program may have read another file through it.
    usleep(2_000)
    try fm.removeItem(at: link)
    try fm.createSymbolicLink(atPath: link.path, withDestinationPath: "s.sh")
    #expect(Fingerprint.ofScript(link.path, pid: child.pid) == nil)
    #expect(Fingerprint.ofScript(file.path, pid: child.pid) != nil)
    #expect(!Fingerprint.unchanged([observed]))

    // Same content, but written after launch: the program may have run another version.
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    #expect(Fingerprint.ofScript(file.path, pid: child.pid) == nil)
    let relaunched = try Child()
    #expect(Fingerprint.ofScript(file.path, pid: relaunched.pid) != nil)
  }

  @Test func resolvesLinks() throws {
    let fm = FileManager.default
    let real = dir.path.realPath
    try fm.createDirectory(at: dir.appending(path: "a/b"), withIntermediateDirectories: true)
    try fm.createSymbolicLink(atPath: dir.appending(path: "up").path, withDestinationPath: "a/b/..")
    try fm.createSymbolicLink(atPath: dir.appending(path: "abs").path, withDestinationPath: real)
    try fm.createSymbolicLink(atPath: dir.appending(path: "loop").path, withDestinationPath: "loop")
    let future = timespec(tv_sec: time(nil) + 60, tv_nsec: 0)
    let past = timespec(tv_sec: 0, tv_nsec: 0)
    #expect(Proc.resolve(dir.path + "/up/b/./", before: future) == real + "/a/b")
    #expect(Proc.resolve(dir.path + "/abs/a", before: future) == real + "/a")
    #expect(Proc.resolve(dir.path + "/loop", before: future) == nil)
    #expect(Proc.resolve(dir.path + "/missing", before: future) == nil)
    #expect(Proc.resolve(dir.path + "/up", before: past) == nil)
    #expect(Proc.resolve(real + "/a", before: past) == real + "/a")
  }

  @Test func observeAndRecheck() throws {
    let file = dir.appending(path: "s.sh")
    try Data("one".utf8).write(to: file)
    let child = try Child()

    let observed = [
      try #require(Fingerprint.observe(.script(argument: file.path, pid: child.pid))),
      try #require(Fingerprint.observe(.process(pid: child.pid, kind: "app"))),
    ]
    #expect(Fingerprint.unchanged(observed))
    try Data("two".utf8).write(to: file)
    #expect(!Fingerprint.unchanged(observed))
    #expect(Fingerprint.observe(.script(argument: "/nonexistent", pid: child.pid)) == nil)
    #expect(Fingerprint.hex(Data([0, 1, 0xab])) == "0001ab")
  }
}

// MARK: - Files

@Suite struct Files {
  @Test func privateFiles() throws {
    let dir = try tempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = dir.appending(path: "sub/data.json")
    #expect(try PrivateFile.read(file) == nil)
    try PrivateFile.write(Data("a".utf8), to: file)
    try PrivateFile.write(Data("b".utf8), to: file)
    #expect(try PrivateFile.read(file) == Data("b".utf8))
    let fm = FileManager.default
    #expect(try fm.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int == 0o600)
    #expect(
      try fm.attributesOfItem(atPath: dir.appending(path: "sub").path)[.posixPermissions] as? Int
        == 0o700)
    #expect(try fm.contentsOfDirectory(atPath: dir.appending(path: "sub").path) == ["data.json"])
  }

  @Test func privateFileErrors() throws {
    let dir = try tempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    #expect(posixCode { _ = try PrivateFile.read(dir) } == .EFTYPE)
    #expect(posixCode { _ = try PrivateFile.read(URL(filePath: "/etc/hosts")) } == .EPERM)

    // Renaming over a directory that isn't empty fails, and the temporary file is removed.
    let target = dir.appending(path: "target")
    try FileManager.default.createDirectory(
      at: target.appending(path: "inner"), withIntermediateDirectories: true)
    #expect(throws: (any Error).self) { try PrivateFile.write(Data("x".utf8), to: target) }
    #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["target"])

    let blocker = dir.appending(path: "blocker")
    try Data().write(to: blocker)
    #expect(throws: (any Error).self) {
      try PrivateFile.write(Data(), to: blocker.appending(path: "file"))
    }
  }
}

@MainActor @Suite final class Store {
  private let file = FileManager.default.temporaryDirectory
    .appending(path: "touchpin-\(UUID().uuidString)").appending(path: "rules.json")

  deinit { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }

  @Test func savesEditsAndDeletes() throws {
    var revoked: [UUID] = []
    let store = RuleStore(file: file, revoke: { revoked.append($0) })
    #expect(store.rules.isEmpty && store.loadProblem == nil)
    var first = rule(name: "One")
    let second = rule(name: "Two")
    try store.save(first)
    try store.save(second)
    first.text = "Changed PIN"
    try store.save(first)
    #expect(RuleStore(file: file, revoke: { _ in }).rules == [first, second])
    try store.delete(first.id)
    #expect(RuleStore(file: file, revoke: { _ in }).rules == [second])
    #expect(revoked == [first.id])
    let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions]
    #expect(mode as? Int == 0o600)
  }

  @Test func failedRevokeKeepsTheRule() throws {
    struct Failed: Error {}
    let r = rule()
    let store = RuleStore(file: file, revoke: { _ in throw Failed() })
    try store.save(r)
    #expect(throws: Failed.self) { try store.delete(r.id) }
    #expect(RuleStore(file: file, revoke: { _ in }).rules == [r])
  }

  @Test func invalidRuleIsKeptButNotActive() throws {
    let store = RuleStore(file: file, revoke: { _ in })
    try store.save(rule(text: "("))
    #expect(store.rules.count == 1 && store.active.isEmpty)
  }

  @Test(arguments: ["{", "[]", #"{"version":3,"rules":[]}"#, #"{"version":2,"rules":[{}]}"#])
  func unusableFileMeansNoRulesAndIsKept(_ json: String) throws {
    try PrivateFile.write(Data(json.utf8), to: file)
    let store = RuleStore(file: file, revoke: { _ in })
    #expect(store.loadProblem != nil && store.rules.isEmpty)
    try store.delete(UUID())
    #expect(try PrivateFile.read(file) == Data(json.utf8))
  }

  @Test func oldRulesAreDiscarded() throws {
    let old =
      #"{"version":1,"rules":[{"id":"\#(UUID())","name":"Old","stack":[{"kind":"app","path":"/a"}],"#
      + #""container":"AXSheet","text":"PIN","isRegex":true}]}"#
    try PrivateFile.write(Data(old.utf8), to: file)
    let store = RuleStore(file: file, revoke: { _ in })
    #expect(store.rules.isEmpty && store.loadProblem == nil)
    let r = rule()
    try store.save(r)
    #expect(RuleStore(file: file, revoke: { _ in }).rules == [r])
  }

  @Test func duplicateIDsAreRefused() throws {
    let r = rule()
    struct Contents: Encodable {
      let version: Int
      let rules: [FieldRule]
    }
    try PrivateFile.write(JSONEncoder().encode(Contents(version: 2, rules: [r, r])), to: file)
    #expect(RuleStore(file: file, revoke: { _ in }).loadProblem == "Two rules have the same id.")
  }

  @Test func unreadableFileIsReportedAndReplacedOnSave() throws {
    try FileManager.default.createDirectory(at: file, withIntermediateDirectories: true)
    let store = RuleStore(file: file, revoke: { _ in })
    #expect(store.loadProblem != nil)
    try FileManager.default.removeItem(at: file)
    try PrivateFile.write(Data("{".utf8), to: file)
    let r = rule()
    try store.save(r)
    #expect(store.loadProblem == nil && RuleStore(file: file, revoke: { _ in }).rules == [r])
  }
}

// MARK: - Accessibility and typing (no Accessibility permission needed)

@Test func permissionNameFollowsTheMacOSRename() {
  let v = { OperatingSystemVersion(majorVersion: $0, minorVersion: $1, patchVersion: 0) }
  #expect(Typer.permissionName(on: v(26, 4)) == "Accessibility")
  #expect(Typer.permissionName(on: v(27, 2)) == "Accessibility")
  #expect(Typer.permissionName(on: v(27, 3)) == "System & App Protection Override")
  #expect(Typer.permissionName(on: v(28, 0)) == "System & App Protection Override")
}

@Suite struct Accessibility {
  @Test func secureFields() {
    #expect(AX.isSecureField(role: nil, subrole: kAXSecureTextFieldSubrole))
    #expect(AX.isSecureField(role: AX.secureRole, subrole: nil))
    #expect(!AX.isSecureField(role: kAXTextFieldRole, subrole: nil))
  }

  @Test func elementQueries() throws {
    let child = try Child()
    let el = AXUIElementCreateApplication(child.pid)
    #expect(AX.pid(of: el) == child.pid)
    _ = AX.app(of: el)
    _ = AX.focused()
    _ = AX.isAlive(el)
    // A process without windows has no accessibility attributes.
    #expect(AX.attr(el, kAXFocusedUIElementAttribute) == nil)
    #expect(AX.string(el, kAXTitleAttribute) == nil)
    #expect(AX.element(el, kAXParentAttribute) == nil)
    #expect(AX.children(el).isEmpty)
    #expect(AX.roleAndSubrole(el).subrole == nil)
    #expect(AX.roleAndParent(el).parent == nil)
    #expect(AX.labels(el, role: kAXStaticTextRole).isEmpty)
    #expect(!Typer.hasText(el))
    #expect(!Typer.isFocused(el))
  }
}

// MARK: - Everything that touches shared state: the vault file, the rule store, the trust check

@MainActor @Suite(.serialized) final class App {
  private let dir: URL
  private var alerts: [NSAlert] = []
  /// The informative text of each alert as it was shown.
  private var shown: [String] = []
  private var answers: [NSApplication.ModalResponse] = []
  private var edit: ((NSAlert) -> Void)?
  private let delegate = AppDelegate()
  private let savedDefaults: [String: Any?]

  init() throws {
    _ = NSApplication.shared
    dir = try tempDir()
    PinVault.file = dir.appending(path: "pin.json")
    VaultGuard.store = MemoryGuardStore()
    RuleStore.shared = RuleStore(file: dir.appending(path: "rules.json"))
    Typer.trustCheck = { _ in false }
    delegate.focused = { nil }
    savedDefaults = Dictionary(
      uniqueKeysWithValues: ["pressReturn", "autoDetect"].map {
        ($0, UserDefaults.standard.object(forKey: $0))
      })
    UserDefaults.standard.register(defaults: ["pressReturn": true, "autoDetect": true])
    delegate.runModal = { [unowned self] alert in
      alerts.append(alert)
      shown.append(alert.informativeText)
      edit?(alert)
      return answers.isEmpty ? .alertFirstButtonReturn : answers.removeFirst()
    }
    delegate.unlockPIN = { _ in throw LAError(.userCancel) }
  }

  isolated deinit {
    delegate.watcher.stop()
    if let item = delegate.statusItem { NSStatusBar.system.removeStatusItem(item) }
    for (key, value) in savedDefaults { UserDefaults.standard.set(value, forKey: key) }
    try? FileManager.default.removeItem(at: dir)
  }

  private var titles: [String] { alerts.map(\.messageText) }

  // MARK: Vault

  private func fakeBlob(ecKey: String = "ec", ephemeral: String = "eph", sealed: String = "sealed")
    -> PinVault.Blob
  {
    PinVault.Blob(
      version: 4, ecKey: Data(ecKey.utf8), ephemeral: Data(ephemeral.utf8),
      kemKey: Data("kem".utf8), kemCiphertext: Data("ct".utf8), sealed: Data(sealed.utf8),
      trusted: nil)
  }

  private func makeSession(trusted: [Program] = [], unreadable: Bool = false) throws -> (
    PinVault.Session, SymmetricKey
  ) {
    let key = SymmetricKey(size: .bits256)
    let blob = fakeBlob()
    try PrivateFile.write(JSONEncoder().encode(blob), to: PinVault.file)
    try VaultGuard.save(.init(vault: blob.id, generation: 0, revokedRules: []))
    return (
      PinVault.Session(
        trusted: trusted, unreadable: unreadable, trustKey: key, blob: blob, generation: 0), key
    )
  }

  private func storedBlob() throws -> PinVault.Blob {
    try JSONDecoder().decode(
      PinVault.Blob.self, from: try #require(try PrivateFile.read(PinVault.file)))
  }

  private func trustList(_ blob: PinVault.Blob, key: SymmetricKey) throws -> PinVault.TrustList {
    let json = try AES.GCM.open(
      AES.GCM.SealedBox(combined: try #require(blob.trusted)), using: key,
      authenticating: blob.trustAAD)
    return try JSONDecoder().decode(PinVault.TrustList.self, from: json)
  }

  private func bytes(_ key: SymmetricKey) -> Data { key.withUnsafeBytes { Data($0) } }

  @Test func vaultErrorsAndLength() {
    let all: [PinVault.VaultError] = [
      .noSecureEnclave, .notSet, .corrupt, .accessControl, .changed, .invalidLength, .outdated,
      .replaced,
    ]
    for e in all { #expect(e.errorDescription?.isEmpty == false) }
    for e in [PinVault.VaultError.corrupt, .outdated, .replaced] {
      #expect(e.recoverySuggestion == "Set the PIN again.")
    }
    #expect(PinVault.VaultError.notSet.recoverySuggestion == nil)
    #expect(PinVault.lengthProblem("123") != nil)
    #expect(PinVault.lengthProblem("1234") == nil)
    #expect(PinVault.lengthProblem("ü😀ab") == nil)
    #expect(PinVault.lengthProblem(String(repeating: "1", count: 64)) != nil)
    #expect(throws: PinVault.VaultError.invalidLength) { try PinVault.store(pin: "1") }
    var bytes: [UInt8] = [1, 2, 3]
    PinVault.wipe(&bytes)
    #expect(bytes.isEmpty)
    var empty: [UInt8] = []
    PinVault.wipe(&empty)
  }

  @Test func unlockNeedsACurrentVault() async throws {
    func unlockError() async -> PinVault.VaultError? {
      do {
        _ = try await PinVault.unlock(reason: "")
        return nil
      } catch {
        return error as? PinVault.VaultError
      }
    }
    #expect(!PinVault.isSet)
    #expect(await unlockError() == .notSet)
    try FileManager.default.createDirectory(at: PinVault.file, withIntermediateDirectories: true)
    #expect(await unlockError() == .corrupt)
    try PinVault.remove()

    // Older formats need the PIN set again; unknown or incomplete ones are unreadable.
    for (json, expected) in [
      (#"{"version":1,"seKey":"","ephemeral":"","sealed":""}"#, PinVault.VaultError.outdated),
      (#"{"version":2,"seKey":"","ephemeral":"","sealed":"","trusted":""}"#, .outdated),
      (#"{"version":3}"#, .outdated),
      (#"{"version":4,"ecKey":"","ephemeral":"","sealed":""}"#, .corrupt),
      (#"{"version":5}"#, .corrupt), ("[]", .corrupt),
    ] {
      try PrivateFile.write(Data(json.utf8), to: PinVault.file)
      #expect(await unlockError() == expected, "\(json)")
    }

    // A vault the rollback guard doesn't know is refused before asking for Touch ID.
    let blob = fakeBlob()
    try PrivateFile.write(JSONEncoder().encode(blob), to: PinVault.file)
    #expect(await unlockError() == .replaced)
    try VaultGuard.save(.init(vault: fakeBlob(sealed: "older").id, generation: 0, revokedRules: []))
    #expect(await unlockError() == .replaced)
    try VaultGuard.store.save(Data("{".utf8))
    #expect(await unlockError() == .replaced)
    try VaultGuard.save(.init(vault: blob.id, generation: 0, revokedRules: []))
    #expect(try PinVault.loadChecked().guard.vault == blob.id)

    try PinVault.remove()
    #expect(try !PinVault.isSet && VaultGuard.load() == nil)
  }

  @Test(.enabled(if: canStorePIN)) func storesInTheSecureEnclave() throws {
    try PinVault.store(pin: "123456")
    let blob = try storedBlob()
    #expect(blob.version == 4 && blob.trusted == nil && !blob.sealed.isEmpty)
    #expect(blob.ephemeral.count == 65 && blob.kemCiphertext.count == 1568)
    #expect(!blob.sealed.contains(Data("123456".utf8)))
    #expect(try VaultGuard.load() == .init(vault: blob.id, generation: 0, revokedRules: []))
  }

  @Test func onlyBothKeysOpenAnUnchangedVault() throws {
    let pin = Data("123456".utf8)
    let ec = P256.KeyAgreement.PrivateKey()
    let kem = try MLKEM1024.PrivateKey()
    func seal() throws -> PinVault.Blob {
      try PinVault.seal(
        pin, ecKey: Data("ec".utf8), ecPublic: ec.publicKey, kemKey: Data("kem".utf8),
        kemPublic: kem.publicKey)
    }
    let blob = try seal()
    let opened = try PinVault.open(blob, ecKey: ec, kemKey: kem)
    #expect(opened.pin == pin && bytes(opened.trustKey).count == 32)
    #expect(try PinVault.open(blob, ecKey: ec, kemKey: kem).trustKey == opened.trustKey)

    #expect(throws: (any Error).self) {
      try PinVault.open(blob, ecKey: P256.KeyAgreement.PrivateKey(), kemKey: kem)
    }
    #expect(throws: (any Error).self) {
      try PinVault.open(blob, ecKey: ec, kemKey: MLKEM1024.PrivateKey())
    }
    let other = try seal()
    #expect(try PinVault.open(other, ecKey: ec, kemKey: kem).trustKey != opened.trustKey)
    for field in ["ecKey", "ephemeral", "kemKey", "kemCiphertext", "sealed"] {
      var json = try #require(
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(blob)) as? [String: Any])
      let swapped = try #require(
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(other)) as? [String: Any])
      json[field] = field.hasSuffix("Key") ? "AAAA" : swapped[field]
      let changed = try JSONDecoder().decode(
        PinVault.Blob.self, from: JSONSerialization.data(withJSONObject: json))
      #expect(throws: (any Error).self, "\(field)") {
        try PinVault.open(changed, ecKey: ec, kemKey: kem)
      }
    }
    // Fields are length-prefixed, so moving bytes from one to the next changes the header.
    #expect(
      fakeBlob(ecKey: "ab", ephemeral: "c").header != fakeBlob(ecKey: "a", ephemeral: "bc").header)
    #expect(blob.id != fakeBlob().id && blob.id.count == 96)
  }

  @Test func trustAddsAndReplacesPrograms() throws {
    let a = Program(kind: "app", path: "/a", hash: "1", detail: nil)
    let b = Program(kind: "app", path: "/b", hash: "2", detail: nil)
    let newA = Program(kind: "app", path: "/a", hash: "3", detail: nil)
    let (session, key) = try makeSession(trusted: [a, b])

    #expect(session.untrusted([a, b]).isEmpty)
    let pending = session.untrusted([
      newA, Program(kind: "app", path: "/c", hash: "4", detail: nil),
    ])
    #expect(pending.map(\.program.path) == ["/a", "/c"])
    #expect(pending[0].previous == a && pending[1].previous == nil)

    try PinVault.trust([newA], session: session, knownRules: [])
    let blob = try storedBlob()
    #expect(blob.version == 4 && blob.id == session.blob.id)
    let list = try trustList(blob, key: key)
    #expect(list.generation == 1 && list.programs == [b, newA])
    #expect(try VaultGuard.load() == .init(vault: blob.id, generation: 1, revokedRules: []))
  }

  @Test func trustRefusesAChangedVault() throws {
    var (session, _) = try makeSession()
    try PrivateFile.write(JSONEncoder().encode(fakeBlob(ecKey: "other")), to: PinVault.file)
    #expect(throws: PinVault.VaultError.changed) {
      try PinVault.trust([], session: session, knownRules: [])
    }

    // The list was saved again since this session was unlocked.
    (session, _) = try makeSession()
    try VaultGuard.save(.init(vault: session.blob.id, generation: 5, revokedRules: []))
    #expect(throws: PinVault.VaultError.changed) {
      try PinVault.trust([], session: session, knownRules: [])
    }
    try VaultGuard.delete()
    #expect(throws: PinVault.VaultError.changed) {
      try PinVault.trust([], session: session, knownRules: [])
    }
  }

  @Test func onlyTheCurrentCopyOfTheTrustedListCounts() throws {
    let a = Program(kind: "app", path: "/a", hash: "1", detail: nil)
    let b = Program(kind: "app", path: "/b", hash: "2", detail: nil)
    let (session, key) = try makeSession()
    let empty = try storedBlob()
    let fresh = try #require(try VaultGuard.load())
    #expect(PinVault.readTrusted(empty, key: key, guard: fresh) == ([], false))

    try PinVault.trust([a], session: session, knownRules: [])
    let first = try storedBlob()
    let gen1 = try #require(try VaultGuard.load())
    #expect(PinVault.readTrusted(first, key: key, guard: gen1) == ([a], false))
    // Restoring the copy from before the list existed.
    #expect(PinVault.readTrusted(empty, key: key, guard: gen1) == ([], true))

    let next = PinVault.Session(
      trusted: [a], unreadable: false, trustKey: key, blob: session.blob, generation: 1)
    try PinVault.trust([b], session: next, knownRules: [])
    let gen2 = try #require(try VaultGuard.load())
    #expect(PinVault.readTrusted(try storedBlob(), key: key, guard: gen2) == ([a, b], false))
    // Restoring an older copy of the list.
    #expect(PinVault.readTrusted(first, key: key, guard: gen2) == ([], true))
    // A wrong key, or the list moved next to another sealed PIN.
    #expect(
      PinVault.readTrusted(first, key: SymmetricKey(size: .bits256), guard: gen1) == ([], true))
    let moved = fakeBlob(sealed: "other").with(trusted: first.trusted)
    #expect(PinVault.readTrusted(moved, key: key, guard: gen1) == ([], true))
  }

  @Test func deletedRulesLoseTheirApproval() throws {
    try VaultGuard.revoke(UUID())
    #expect(try VaultGuard.load() == nil)

    let kept = rule(name: "Kept")
    let deleted = rule(name: "Deleted")
    let forgotten = rule(name: "Forgotten")
    let keptEntry = try #require(kept.approval)
    let deletedEntry = try #require(deleted.approval)
    let forgottenEntry = try #require(forgotten.approval)
    #expect(keptEntry.ruleID == kept.id)
    let a = Program(kind: "app", path: "/a", hash: "1", detail: nil)
    let (session, key) = try makeSession()
    let all = [keptEntry, deletedEntry, forgottenEntry, a]
    try PinVault.trust(all, session: session, knownRules: [])

    try VaultGuard.revoke(deleted.id)
    try VaultGuard.revoke(deleted.id)
    let record = try #require(try VaultGuard.load())
    #expect(record.generation == 1 && record.revokedRules == [deleted.id])
    #expect(
      PinVault.readTrusted(try storedBlob(), key: key, guard: record)
        == ([keptEntry, forgottenEntry, a], false))

    // Saving again drops revoked rules and rules that no longer exist, and clears revocations.
    let b = Program(kind: "app", path: "/b", hash: "2", detail: nil)
    let next = PinVault.Session(
      trusted: all, unreadable: false, trustKey: key, blob: session.blob, generation: 1)
    try PinVault.trust([b], session: next, knownRules: [kept.id, deleted.id])
    #expect(try trustList(try storedBlob(), key: key).programs == [keptEntry, a, b])
    #expect(try VaultGuard.load()?.revokedRules == [])

    // Deleting a rule through the store revokes it.
    try RuleStore.shared.save(kept)
    try RuleStore.shared.delete(kept.id)
    #expect(try VaultGuard.load()?.revokedRules == [kept.id])
  }

  // MARK: Typing

  @Test func typerNeverTypesIntoAnUnfocusedField() throws {
    let child = try Child()
    let el = AXUIElementCreateApplication(child.pid)
    Typer.trustCheck = { $0 }
    #expect(Typer.isTrusted(prompt: true) && !Typer.isTrusted(prompt: false))

    guard case .failed(let why) = Typer.type([0xFF], into: el, pressReturn: true) else {
      Issue.record("invalid UTF-8 must fail")
      return
    }
    #expect(why.contains("not valid text"))
    guard case .focusLost = Typer.type(Array("1234".utf8), into: el, pressReturn: false),
      case .focusLost = Typer.type([], into: el, pressReturn: true),
      case .filled = Typer.type([], into: el, pressReturn: false)
    else {
      Issue.record("unexpected outcome")
      return
    }
  }

  @Test func focusWaitGivesUp() async throws {
    let child = try Child()
    var result: Bool?
    let wait = FocusWait(on: AXUIElementCreateApplication(child.pid)) { result = $0 }
    await until({ result != nil }, timeout: 5)
    #expect(result == false)
    _ = wait
    _ = AXFocusObserver(pid: child.pid, element: AXUIElementCreateApplication(child.pid)) {}
  }

  // MARK: Prompt watcher

  private func inspection(
    _ r: FieldRule?, stack: ProgramStack = live([(.app, "/bin/sleep")]),
    programs: [Fingerprint.Observed]? = nil, appName: String = "Sleep"
  ) -> PromptWatcher.Inspection {
    let observed =
      programs
      ?? stack.programs.map {
        Fingerprint.Observed(
          probe: $0.probe,
          program: Program(kind: "app", path: $0.path, hash: "cdhash:1", detail: nil))
      }
    return PromptWatcher.Inspection(
      pid: 42, role: AX.secureRole, subrole: nil, appName: appName,
      candidates: r.map { [$0] } ?? [], stack: stack, containerRole: kAXSheetRole, fieldCount: 1,
      texts: ["Enter the PIN"], match: r, programs: observed)
  }

  @Test func inspectionStages() throws {
    let r = rule(stack: [Entry(kind: .app, path: "/bin/sleep", requirement: nil)])
    var info = inspection(r)
    #expect(info.isSecure && info.scanOK)
    #expect(info.placed == [r] && info.recognized == [r])
    #expect(info.rule == r && info.isPinPrompt)

    let child = try Child()
    let withParent = PromptWatcher.Inspection(
      pid: child.pid, role: nil, subrole: kAXSecureTextFieldSubrole, appName: "", candidates: [r],
      stack: ProgramStack(pid: child.pid), containerRole: kAXSheetRole, fieldCount: 1, match: r,
      programs: [])
    #expect(withParent.rule == nil)

    info.texts = ["Other"]
    #expect(info.recognized.isEmpty)
    info.containerRole = kAXWindowRole
    #expect(info.placed.isEmpty)
    info.inWebContent = true
    info.containerRole = kAXSheetRole
    #expect(info.placed.isEmpty)
    info.fieldCount = 2
    #expect(!info.scanOK && info.rule == nil)
  }

  @Test func inspectChecksTheProgramFirst() throws {
    let child = try Child()
    let el = AXUIElementCreateApplication(child.pid)
    #expect(PromptWatcher.inspect(AXUIElementCreateApplication(getpid())) == nil)
    #expect(PromptWatcher.inspect(el, stopEarly: true) == nil)

    let info = try #require(PromptWatcher.inspect(el))
    #expect(info.pid == child.pid && info.candidates.isEmpty && !info.isPinPrompt)

    try RuleStore.shared.save(
      rule(stack: [Entry(kind: .app, path: "/bin/sleep", requirement: nil)]))
    #expect(PromptWatcher.inspect(el, stopEarly: true) == nil)
    #expect(PromptWatcher.inspect(el)?.candidates.count == 1)
  }

  @Test func watcherLifecycle() throws {
    let w = PromptWatcher()
    w.follow(1)
    w.start()
    w.start()
    w.fallbackTick()
    w.follow(getpid())
    w.tick()
    Typer.trustCheck = { _ in true }
    w.tick()
    w.isPaused = true
    w.tick()
    w.stop()
    w.stop()

    let child = try Child()
    let el = AXUIElementCreateApplication(child.pid)
    w.markHandled(el)
    w.markHandled(el)

    let now = Date()
    w.recordFill(at: now - 31)
    w.recordFill(at: now - 20)
    w.recordFill(at: now - 10)
    #expect(!w.filledTooOften(now: now))
    w.recordFill(at: now)
    #expect(w.filledTooOften(now: now) && w.filledTooOften(now: now + 9))
    #expect(!w.filledTooOften(now: now + 10))
    w.forgetFills()
    #expect(!w.filledTooOften(now: now))

    // A rule for the program in front makes the watcher follow its focus.
    let front = try #require(NSWorkspace.shared.frontmostApplication?.processIdentifier)
    let path = try #require(Proc.exePath(front))
    try RuleStore.shared.save(rule(stack: [Entry(kind: .app, path: path, requirement: nil)]))
    w.start()
    w.fallbackTick()
    w.stop()
  }

  // MARK: Rule form

  @Test func ruleForm() {
    let r = rule(stack: [osascript, askpass, ssh])
    let form = RuleForm(r, seenTexts: [])
    #expect(form.edited == r && form.problem == nil)
    form.nameField.stringValue = "  Renamed \n"
    #expect(form.edited.name == "Renamed")
    form.nameField.stringValue = ""
    #expect(form.problem == "The name is empty.")

    let fromDialog = RuleForm(r, seenTexts: ["Something else"])
    #expect(fromDialog.problem?.contains("doesn’t match") == true)
    #expect(RuleForm(r, seenTexts: ["Please Enter the PIN"]).problem == nil)

    #expect(
      RuleForm.describe(r.stack)
        == "/usr/bin/osascript\nrunning \(askpass.path)\nstarted by \(ssh.path)")
  }

  // MARK: App delegate

  @Test func launchesAndShowsStatus() async throws {
    UserDefaults.standard.removeObject(forKey: "autoDetect")
    answers = [.alertSecondButtonReturn]
    delegate.applicationDidFinishLaunching(Notification(name: .init("test")))
    let button = try #require(delegate.statusItem.button)
    #expect(button.toolTip == "TouchPIN — No PIN stored" && button.appearsDisabled)
    await until { !self.alerts.isEmpty }
    #expect(titles == ["Store your PIN"])
    #expect(NSApp.mainMenu?.items.first?.submenu?.title == "Edit")

    try Data().write(to: PinVault.file)
    delegate.updateStatusIcon()
    #expect(delegate.status == .ready && button.toolTip == "TouchPIN")
    delegate.toggleAutoDetect()
    #expect(delegate.status == .autoOff && delegate.statusText == "Auto-detect off")
    delegate.toggleAutoDetect()
    delegate.busy = true
    #expect(delegate.statusText == "Waiting for Touch ID…")
    delegate.busy = false
    #expect(delegate.statusText == "Ready")
  }

  private func menu() -> NSMenu {
    let menu = NSMenu()
    delegate.menuNeedsUpdate(menu)
    return menu
  }

  @Test func menuReflectsTheState() throws {
    var items = menu().items
    #expect(items[0].title == "Grant \(Typer.permissionName()) Permission…")
    #expect(items.contains { $0.title == "Set PIN…" })
    #expect(items.first { $0.title == "Type PIN" }?.action == nil)
    #expect(items.first { $0.title == "Auto-detect" }?.subtitle == "No rules yet")
    let rules = try #require(items.first { $0.title == "Rules" }?.submenu)
    #expect(rules.items.first?.title == "No rules yet")

    Typer.trustCheck = { _ in true }
    try Data().write(to: PinVault.file)
    try RuleStore.shared.save(rule(name: "Good"))
    try RuleStore.shared.save(rule(name: "", text: "("))
    items = menu().items
    #expect(items[0].title == "Ready")
    #expect(items.contains { $0.title == "Change PIN…" })
    #expect(items.first { $0.title == "Type PIN" }?.action != nil)
    #expect(items.first { $0.title == "Auto-detect" }?.subtitle == "1 rule")
    let list = try #require(items.first { $0.title == "Rules" }?.submenu).items
    #expect(list[0].title == "Good" && list[0].subtitle == "Enter the PIN")
    #expect(list[1].title == "Unnamed rule" && list[1].subtitle?.hasPrefix("Not used:") == true)

    try RuleStore.shared.save(rule(name: "Third"))
    #expect(menu().items.first { $0.title == "Auto-detect" }?.subtitle == "2 rules")

    delegate.busy = true
    #expect(menu().items[0].title == "Waiting for Touch ID…")
    delegate.busy = false
    delegate.toggleAutoDetect()
    #expect(menu().items[0].title == "Auto-detect off")
    delegate.toggleAutoDetect()

    try PrivateFile.write(Data("{".utf8), to: dir.appending(path: "rules.json"))
    let broken = try #require(menu().items.first { $0.title == "Rules" }?.submenu)
    #expect(broken.items[0].title == "Rules file can’t be used")
  }

  @Test func togglesReturn() {
    let before = UserDefaults.standard.bool(forKey: "pressReturn")
    delegate.toggleReturn()
    #expect(UserDefaults.standard.bool(forKey: "pressReturn") == !before)
    delegate.toggleReturn()
  }

  @Test func editsSavesAndDeletesRules() throws {
    let store = RuleStore.shared
    let sender = NSMenuItem()
    delegate.editRule(sender)
    #expect(alerts.isEmpty)

    var r = rule(name: "Old")
    try store.save(r)
    sender.representedObject = r.id
    delegate.busy = true
    delegate.editRule(sender)
    delegate.busy = false
    #expect(alerts.isEmpty)

    // Cancel, then save a changed name.
    answers = [.alertSecondButtonReturn]
    delegate.editRule(sender)
    edit = { alert in
      ((alert.accessoryView as? NSGridView)?.cell(atColumnIndex: 1, rowIndex: 0).contentView
        as? NSTextField)?.stringValue = "New"
    }
    answers = [.alertFirstButtonReturn]
    delegate.editRule(sender)
    edit = nil
    r.name = "New"
    #expect(store.rules == [r])
    #expect(titles == ["Edit rule", "Edit rule"])
    #expect(alerts[0].buttons.map(\.title) == ["Save", "Cancel", "Delete"])

    // An invalid rule is not saved: the problem is shown and the alert stays.
    let bad = rule(name: "Bad", text: "(")
    try store.save(bad)
    sender.representedObject = bad.id
    alerts = []
    answers = [.alertFirstButtonReturn, .alertSecondButtonReturn]
    delegate.editRule(sender)
    #expect(
      alerts.count == 2 && alerts[0].informativeText.hasPrefix("The regular expression is not"))

    answers = [.alertThirdButtonReturn]
    delegate.editRule(sender)
    #expect(store.rules == [r])
  }

  @Test func savingOverAnUnusableRulesFile() throws {
    let file = dir.appending(path: "rules.json")
    try PrivateFile.write(Data("{".utf8), to: file)
    answers = [.alertFirstButtonReturn]
    #expect(!delegate.saveRule(rule()))
    #expect(titles == ["Replace the rules file?"])

    answers = [.alertSecondButtonReturn]
    #expect(delegate.saveRule(rule()))
    #expect(RuleStore.shared.rules.count == 1)

    // The file can't be replaced: the error is shown.
    try FileManager.default.removeItem(at: file)
    try FileManager.default.createDirectory(
      at: file.appending(path: "inner"), withIntermediateDirectories: true)
    alerts = []
    answers = [.alertSecondButtonReturn, .alertFirstButtonReturn]
    #expect(!delegate.saveRule(rule()))
    #expect(titles == ["Replace the rules file?", "Could not save the rule"])
  }

  @Test func newRuleFromADialog() {
    let draft = rule(name: "Draft")
    answers = [.alertSecondButtonReturn]
    #expect(!delegate.showRule(draft, seenTexts: ["Enter the PIN"]))
    #expect(alerts[0].messageText == "Add rule" && alerts[0].buttons.count == 2)
    #expect(delegate.showRule(draft, seenTexts: ["Enter the PIN"]))
    #expect(RuleStore.shared.rules == [draft])
  }

  @Test func addRuleNeedsAFocusedField() async {
    delegate.addRule()
    await until({ !self.alerts.isEmpty }, timeout: 5)
    #expect(titles == ["No field to make a rule from"])
  }

  @Test func typePINNeedsAFocusedField() {
    delegate.typePIN()
    #expect(titles == ["No field to fill"])
  }

  @Test func typePINWithoutAFocusedFieldAsksForTheApp() throws {
    let child = try Child()
    delegate.focused = { nil }
    delegate.frontmostPID = { child.pid }

    // Without permission every app looks like this, so nothing is offered.
    Typer.trustCheck = { _ in false }
    delegate.typePIN()
    #expect(titles == ["No field to fill"])

    Typer.trustCheck = { _ in true }
    answers = [.alertFirstButtonReturn]
    delegate.typePIN()
    #expect(titles.last == "Type your PIN into pid \(child.pid)?")
    #expect(alerts.last?.informativeText.contains("Return is not pressed") == true)
    #expect(!delegate.busy)

    // TouchPIN itself is never a target.
    delegate.frontmostPID = { getpid() }
    delegate.typePIN()
    #expect(titles.last == "No field to fill")
  }

  @Test func appElementsAreFocusedWhenFrontmost() throws {
    let child = try Child()
    let app = AXUIElementCreateApplication(child.pid)
    #expect(AX.isApp(app) && !AX.isApp(AXUIElementCreateSystemWide()))
    #expect(!Typer.isFocused(app))
  }

  @Test func keyLayoutFindsDigits() {
    let keys = KeyLayout.current()
    let digits = "0123456789".unicodeScalars.compactMap { keys[$0] }
    #expect(digits.count == 10 && Set(digits.map(\.code)).count == 10)
    // Digits share their keys on common layouts, with or without Shift.
    #expect(keys["1"]?.code == 18 && keys["0"]?.code == 29)
  }

  @Test func alertsHaveOneWidth() {
    var widths: [CGFloat] = []
    edit = { alert in
      alert.layout()
      widths.append(alert.window.frame.width)
    }
    answers = Array(repeating: .alertSecondButtonReturn, count: 6)
    delegate.showAlert("Short", "Text")
    delegate.showAlert("Long", String(repeating: "A long line of text. ", count: 60))
    _ = delegate.confirm("Remove the stored PIN?", "Text", action: "Remove")
    delegate.setPIN()
    delegate.showRule(rule(name: "Rule", text: "PIN"))
    delegate.showRule(rule(name: "Rule", text: "PIN"), seenTexts: ["PIN"])
    #expect(widths == Array(repeating: 520, count: 6))
  }

  @Test func setPIN() async throws {
    var fields: [NSSecureTextField] = []
    edit = { alert in
      fields = alert.accessoryView?.subviews.compactMap { $0 as? NSSecureTextField } ?? []
    }
    delegate.busy = true
    delegate.setPIN()
    delegate.busy = false
    #expect(alerts.isEmpty)

    answers = [.alertSecondButtonReturn]
    delegate.setPIN()
    #expect(titles == ["Store your PIN"] && fields.count == 2)

    // Mismatch, too short, then valid.
    var entries = [("1234", "5678"), ("12", "12"), ("123456", "123456")]
    alerts = []
    shown = []
    edit = { alert in
      let fields = alert.accessoryView?.subviews.compactMap { $0 as? NSSecureTextField } ?? []
      guard fields.count == 2, !entries.isEmpty else { return }
      let (a, b) = entries.removeFirst()
      fields[0].stringValue = a
      fields[1].stringValue = b
    }
    answers = [.alertFirstButtonReturn, .alertFirstButtonReturn, .alertFirstButtonReturn]
    delegate.setPIN()
    #expect(shown[1].hasPrefix("The PINs don’t match."))
    #expect(shown[2].hasPrefix(PinVault.lengthRule))
    if canStorePIN {
      #expect(PinVault.isSet && alerts.count == 3)
    } else {
      #expect(titles.last == "Could not store the PIN")
    }
  }

  @Test func removePIN() throws {
    try Data().write(to: PinVault.file)
    delegate.busy = true
    delegate.removePIN()
    delegate.busy = false
    answers = [.alertFirstButtonReturn]
    delegate.removePIN()
    #expect(PinVault.isSet && titles == ["Remove the stored PIN?"])
    answers = [.alertSecondButtonReturn]
    delegate.removePIN()
    #expect(!PinVault.isSet)

    // Removal fails when the folder is read-only.
    try Data().write(to: PinVault.file)
    try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: dir.path)
    defer {
      try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
    }
    alerts = []
    answers = [.alertSecondButtonReturn, .alertFirstButtonReturn]
    delegate.removePIN()
    #expect(titles == ["Remove the stored PIN?", "Could not remove the PIN"])
  }

  @Test func reportsUnlockErrors() {
    for code in [LAError.Code.userCancel, .systemCancel, .appCancel, .userFallback] {
      delegate.report(LAError(code))
    }
    #expect(alerts.isEmpty)
    delegate.report(LAError(.biometryLockout))
    delegate.report(LAError(.biometryNotEnrolled))
    delegate.report(LAError(.authenticationFailed))
    delegate.report(PinVault.VaultError.corrupt)
    #expect(
      titles == [
        "Touch ID is locked", "Touch ID is not available", "Could not unlock the PIN",
        "Could not unlock the PIN",
      ])
    #expect(alerts[2].informativeText.contains("fingerprints"))
    #expect(alerts[3].informativeText.contains("Set the PIN again."))
  }

  @Test func copyPIN() async throws {
    delegate.busy = true
    delegate.copyPIN()
    delegate.busy = false
    answers = [.alertSecondButtonReturn]
    delegate.copyPIN()
    #expect(titles == ["Store your PIN"])

    try Data().write(to: PinVault.file)
    delegate.copyPIN()
    #expect(delegate.busy)
    await until { !self.delegate.busy }
    #expect(titles.count == 1)

    // Quitting clears the clipboard only if it still holds the PIN.
    delegate.applicationWillTerminate(Notification(name: .init("test")))
    let before = NSPasteboard.general.changeCount
    delegate.clipCount = before - 1
    delegate.applicationWillTerminate(Notification(name: .init("test")))
    #expect(NSPasteboard.general.changeCount == before)
  }

  // MARK: Approval and filling

  private func prompt(
    _ r: FieldRule, programs: [Program], unreadable: Bool = false
  ) -> PromptWatcher.Inspection {
    inspection(
      r,
      stack: ProgramStack(
        programs: programs.map {
          .init(kind: .app, path: $0.path, probe: .process(pid: 1, kind: "app"))
        }),
      programs: programs.map {
        Fingerprint.Observed(probe: .process(pid: 1, kind: "app"), program: $0)
      })
  }

  @Test func approvalExplainsWhatIsNew() throws {
    let a = Program(kind: "app", path: "/a", hash: "cdhash:1", detail: nil)
    let a2 = Program(kind: "app", path: "/a", hash: "cdhash:2", detail: "v2")
    let b = Program(kind: "app", path: "/b", hash: "cdhash:3", detail: nil)
    let r = rule(stack: [Entry(kind: .app, path: "/a", requirement: nil)])
    let approval = try #require(r.approval)

    // Nothing to approve without a rule, or when everything is trusted.
    var (session, _) = try makeSession(trusted: [approval, a])
    #expect(delegate.approve(inspection(nil), session: session) == .declined)
    #expect(delegate.approve(prompt(r, programs: [a]), session: session) == .trusted)

    answers = [.alertFirstButtonReturn]
    #expect(delegate.approve(prompt(r, programs: [a2]), session: session) == .declined)
    #expect(titles.last == "Trust this program with your PIN?")
    #expect(alerts.last?.informativeText.contains("CHANGED") == true)

    (session, _) = try makeSession(trusted: [approval])
    answers = [.alertFirstButtonReturn]
    var r2 = r
    r2.text = "Changed"
    let pair = rule(stack: [
      Entry(kind: .app, path: "/a", requirement: nil),
      Entry(kind: .parent, path: "/b", requirement: nil),
    ])
    (session, _) = try makeSession(trusted: [try #require(pair.approval)])
    let twoPrograms = prompt(pair, programs: [a, b])
    _ = delegate.approve(twoPrograms, session: session)
    #expect(titles.last == "Trust these programs with your PIN?")

    (session, _) = try makeSession(trusted: [approval, a], unreadable: true)
    answers = [.alertFirstButtonReturn]
    _ = delegate.approve(prompt(r2, programs: [a]), session: session)
    #expect(titles.last == "Trust this rule with your PIN?")
    #expect(alerts.last?.informativeText.contains("could not be read") == true)
    #expect(alerts.last?.informativeText.contains("CHANGED since you approved it") == true)

    (session, _) = try makeSession()
    answers = [.alertSecondButtonReturn]
    #expect(delegate.approve(prompt(r, programs: [a]), session: session) == .approved)
    #expect(titles.last == "Trust this rule and its programs with your PIN?")
    #expect(alerts.last?.informativeText.contains("not approved yet") == true)
    #expect(alerts.last?.informativeText.contains("not seen before") == true)

    // The vault changed in the meantime.
    try PinVault.remove()
    answers = [.alertSecondButtonReturn, .alertFirstButtonReturn]
    #expect(delegate.approve(prompt(r, programs: [a]), session: session) == .declined)
    #expect(titles.last == "Could not save the trusted programs")
  }

  @Test func unlockAndTypeGuards() async throws {
    let child = try Child()
    let target = AXUIElementCreateApplication(child.pid)
    let r = rule(stack: [Entry(kind: .app, path: "/a", requirement: nil)])
    let a = Program(kind: "app", path: "/a", hash: "cdhash:1", detail: nil)
    let info = prompt(r, programs: [a])

    // No PIN: asks for one.
    answers = [.alertSecondButtonReturn]
    delegate.unlockAndType(info, target: target, reactivate: false)
    #expect(titles == ["Store your PIN"])

    // Not trusted for Accessibility.
    try Data().write(to: PinVault.file)
    delegate.unlockAndType(info, target: target, reactivate: false)
    #expect(!delegate.busy)

    // Touch ID cancelled.
    Typer.trustCheck = { _ in true }
    delegate.unlockAndType(info, target: target, reactivate: false)
    await until { !self.delegate.busy }

    // The approval is declined.
    let (session, _) = try makeSession()
    delegate.unlockPIN = { _ in (Array("1234".utf8), session) }
    answers = [.alertFirstButtonReturn]
    delegate.unlockAndType(info, target: target, reactivate: false)
    await until { !self.delegate.busy }
    #expect(titles.last == "Trust this rule and its programs with your PIN?")
  }

  @Test func fillingWaitsForFocus() async throws {
    let child = try Child()
    let target = AXUIElementCreateApplication(child.pid)
    let r = rule(stack: [Entry(kind: .app, path: "/a", requirement: nil)])
    let a = Program(kind: "app", path: "/a", hash: "cdhash:1", detail: nil)
    let info = prompt(r, programs: [a])
    let (session, _) = try makeSession(trusted: [try #require(r.approval), a])
    Typer.trustCheck = { _ in true }
    delegate.unlockPIN = { _ in (Array("1234".utf8), session) }

    // The third fill in 30 seconds: the user is asked before the next one.
    delegate.watcher.recordFill()
    delegate.watcher.recordFill()
    #expect(delegate.okToFill(info) && titles.isEmpty)
    delegate.watcher.recordFill()
    answers = [.alertFirstButtonReturn]
    delegate.autoFill(target, info)
    #expect(titles == ["Fill the PIN again?"] && !delegate.busy)

    // The field never gets focus, so nothing is typed.
    delegate.watcher.forgetFills()
    delegate.autoFill(target, info)
    #expect(delegate.busy)
    await until({ !self.delegate.busy }, timeout: 5)
    #expect(!delegate.busy && delegate.focusWait == nil)
    #expect(titles == ["Fill the PIN again?"])
  }
}

@MainActor struct TruncationTests {
  @Test func shortTextIsKept() {
    #expect(AppDelegate.truncated("sudo", to: 10) == "sudo")
    #expect(AppDelegate.truncated("0123456789", to: 10) == "0123456789")
  }

  @Test func longTextEndsInEllipsisWithinLimit() {
    let cut = AppDelegate.truncated("Enter PIN for your security key please", to: 10)
    #expect(cut == "Enter PIN…")
    #expect(cut.count <= 10)
  }
}
