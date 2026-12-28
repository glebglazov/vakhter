import Foundation

/// The facts of one call that waits for the owner. The app writes its card from
/// them and signs them, so it reads only an ask that it knows in full.
public struct Ask: Codable, Hashable, Sendable {
    public let harness, caller, label, session: String
    public let tool, secret: String
    public let kind: String // of the tool: http, aws or ssh
    public let title: String
    public let method, host, path, rule: String
    public let command: String
    public let commandCut: Int
    public let commandSeen: Bool
    public let folder, reason: String
    public let scope: Scope
    public let hold: Int64 // seconds; 0: until the command or the token ends

    public enum Scope: String, Codable, Sendable { case command, reason, session }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case harness, caller, label, session, tool, secret, kind, title, method, host, path, rule, command
        case commandCut = "command_cut", commandSeen = "command_seen"
        case folder, reason, scope, hold
    }

    private struct AnyKey: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue _: Int) { nil }
    }

    /// nil: the request has no ask, or one with a part that this app does not
    /// know. The app then shows the words of the gateway and signs those.
    static func known<K>(in c: KeyedDecodingContainer<K>, _ key: K) -> Ask? {
        guard let all = try? c.nestedContainer(keyedBy: AnyKey.self, forKey: key),
              all.allKeys.allSatisfy({ CodingKeys(stringValue: $0.stringValue) != nil }) else { return nil }
        return try? c.decode(Ask.self, forKey: key)
    }
}

// The words of the card.
extension Ask {
    /// The program that asks: the agent program, or the caller of the policy.
    public var program: String {
        switch harness {
        case "": caller
        case "claude": "Claude Code"
        case "codex": "Codex"
        case "opencode": "OpenCode"
        default: harness
        }
    }

    /// The name of the work, or of the program when the work has none.
    public var work: String { label.isEmpty ? program : label }

    /// The name of the secret in the policy. It is not the secret.
    public var name: String { "\(tool)/\(secret)" }

    /// What the secret opens, in words.
    public var access: String {
        if !title.isEmpty { return title }
        return switch (kind, method) {
        case ("ssh", "ssh-login"): "SSH login to \(host)"
        case ("ssh", "sshsig"): "SSH signature for \(path)"
        case ("aws", _): "AWS keys: \(secret)"
        default: "\(tool): \(secret)"
        }
    }

    /// The line of a notice, below the work.
    public func notice(on gateway: String) -> String {
        "\(label.isEmpty ? "Asks" : "\(program) asks") for \(access) on \(gateway)."
    }

    /// The exact call, as the gateway got it.
    public var call: String { [method, host + path].filter { !$0.isEmpty }.joined(separator: " ") }

    /// What an approval gives, as one sentence.
    public var gives: String {
        let session = session.isEmpty ? "this token" : "this session"
        let calls = rule.isEmpty ? "" : " for the calls of the rule “\(rule)”"
        let time = hold > 0 ? "for \(Self.words(hold))" : "until it ends"
        return switch scope {
        case .command: "This command may use \(name)\(calls) until it ends."
        case .reason: "Each command of \(session) that gives this reason may use \(name)\(calls) \(time)."
        case .session: "Each command of \(session) may use \(name)\(calls) \(time)."
        }
    }

    /// The same for a button.
    public var approve: String {
        let time = hold > 0 ? " for \(Self.words(hold))" : ""
        return switch scope {
        case .command: "Approve this command"
        case .reason: "Approve this reason\(time)"
        case .session: "Approve this \(session.isEmpty ? "token" : "session")\(time)"
        }
    }

    static func words(_ seconds: Int64) -> String {
        func count(_ n: Int64, _ unit: String) -> String { "\(n) \(unit)\(n == 1 ? "" : "s")" }
        let parts = [(seconds / 3600, "hour"), (seconds / 60 % 60, "minute"), (seconds % 60, "second")]
        return parts.filter { $0.0 > 0 }.map(count).joined(separator: " ")
    }

    /// The command on one line, for a list. The folder of the program is left out,
    /// because a long one leaves no place for the rest.
    public var commandLine: String {
        var words = command.split(whereSeparator: \.isWhitespace)
        if let program = words.first, program.hasPrefix("/"), let name = program.split(separator: "/").last { words[0] = name }
        return words.joined(separator: " ")
    }

    /// The first word of the command, and the rest.
    public var commandParts: (program: Substring, rest: Substring) {
        let end = command.firstIndex(where: \.isWhitespace) ?? command.endIndex
        return (command[..<end], command[end...])
    }
}
