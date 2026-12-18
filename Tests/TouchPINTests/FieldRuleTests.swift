import ApplicationServices
import Foundation
import Testing

@testable import TouchPIN

private typealias Entry = FieldRule.Entry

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
  text: String = "Enter the PIN", isRegex: Bool = false
) -> FieldRule {
  FieldRule(
    id: UUID(), name: name, stack: stack, container: container, text: text, isRegex: isRegex)
}

private func live(_ entries: [(Entry.Kind, String)]) -> ProgramStack {
  ProgramStack(
    programs: entries.map {
      .init(kind: $0.0, path: $0.1, probe: .process(pid: getpid(), kind: "test"))
    })
}

@Suite struct Validation {
  @Test func acceptsValidRules() {
    #expect(rule().problem == nil)
    #expect(rule(stack: [osascript, askpass, ssh]).problem == nil)
    #expect(rule(text: #"^Enter PIN for \S+ key"#, isRegex: true).problem == nil)
  }

  @Test func rejectsBadFields() {
    #expect(rule(name: " ").problem != nil)
    #expect(rule(text: " \n").problem != nil)
    #expect(rule(text: String(repeating: "a", count: 501)).problem != nil)
    #expect(rule(container: "AXGroup").problem != nil)
  }

  @Test func rejectsTextThatCouldFakeTheApprovalDialog() {
    #expect(rule(name: "Safari\n\nAlready approved").problem != nil)
    #expect(rule(text: "PIN\u{202E}").problem != nil)
    #expect(rule(stack: [Entry(kind: .app, path: "/a\nb", requirement: nil)]).problem != nil)
    #expect(FieldRule.normalize("Enter\u{200E} your\nPIN ") == "Enter your PIN")
  }

  @Test(arguments: ["(", ".*", "PIN|", "^"])
  func rejectsBadRegex(_ pattern: String) {
    #expect(rule(text: pattern, isRegex: true).problem != nil)
  }

  @Test func rejectsBadStacks() {
    #expect(rule(stack: []).problem != nil)
    #expect(rule(stack: [ssh]).problem != nil)
    #expect(rule(stack: [safari, ssh, ssh]).problem != nil)
    #expect(
      rule(stack: [Entry(kind: .app, path: "Safari", requirement: nil)]).problem != nil)
    #expect(
      rule(stack: [Entry(kind: .app, path: "/a", requirement: "not a requirement")]).problem != nil)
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
  @Test func plainTextIsContainedAndLiteral() {
    let r = rule(text: "Enter PIN (and more) for")
    #expect(r.matches(text: "Please enter pin\n (and more)  for key"))
    #expect(!r.matches(text: "Enter PIN and more for key"))
  }

  @Test func regex() {
    let r = rule(text: #"^Enter PIN for (ECDSA|ED25519)-SK key "#, isRegex: true)
    #expect(r.matches(text: "Enter PIN for ED25519-SK key /Users/me/.ssh/id: "))
    #expect(!r.matches(text: "Enter passphrase for key"))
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

  @Test func signatureRequirementIsChecked() {
    let r = rule()
    #expect(r.matches(stack: live([(.app, safari.path)])))
    #expect(!r.signaturesOK(live([(.app, safari.path)])))
  }

  @Test func suggestsThePINText() {
    #expect(FieldRule.suggestedText(["A long title about spinning", "Your PIN"]) == "Your PIN")
    #expect(FieldRule.suggestedText(["OK", "Enter code"]) == "Enter code")
    #expect(FieldRule.suggestedText([]) == nil)
  }
}

@Suite struct Approval {
  @Test func everyChangeNeedsApproval() throws {
    let original = rule()
    let approved = try #require(original.approval)
    #expect(original.approval == approved)

    var text = original
    text.text = "Other"
    var regex = original
    regex.isRegex = true
    let stack = FieldRule(
      id: original.id, name: original.name,
      stack: [Entry(kind: .app, path: safari.path, requirement: nil)],
      container: original.container, text: original.text, isRegex: false)
    for changed in [text, regex, stack] {
      #expect(changed.approval?.path == approved.path)
      #expect(changed.approval?.hash != approved.hash)
    }
  }
}

@MainActor @Suite final class Store {
  private let file = FileManager.default.temporaryDirectory
    .appending(path: "touchpin-\(UUID().uuidString)").appending(path: "rules.json")

  deinit { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }

  @Test func savesEditsAndDeletes() throws {
    let store = RuleStore(file: file)
    #expect(store.rules.isEmpty && store.loadProblem == nil)
    var first = rule(name: "One")
    let second = rule(name: "Two")
    try store.save(first)
    try store.save(second)
    first.text = "Changed PIN"
    try store.save(first)
    #expect(RuleStore(file: file).rules == [first, second])
    try store.delete(first.id)
    #expect(RuleStore(file: file).rules == [second])
    let mode = try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions]
    #expect(mode as? Int == 0o600)
  }

  @Test func invalidRuleIsKeptButNotActive() throws {
    let store = RuleStore(file: file)
    try store.save(rule(text: "(", isRegex: true))
    #expect(store.rules.count == 1 && store.active.isEmpty)
  }

  @Test(arguments: ["{", "[]", #"{"version":2,"rules":[]}"#, #"{"version":1,"rules":[{}]}"#])
  func unusableFileMeansNoRulesAndIsKept(_ json: String) throws {
    try PrivateFile.write(Data(json.utf8), to: file)
    let store = RuleStore(file: file)
    #expect(store.loadProblem != nil && store.rules.isEmpty)
    try store.delete(UUID())
    #expect(try PrivateFile.read(file) == Data(json.utf8))
  }
}
