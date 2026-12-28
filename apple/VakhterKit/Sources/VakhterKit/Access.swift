import Foundation

/// An approval that still lets calls through on a gateway.
public struct Access: Decodable, Hashable, Identifiable, Sendable {
    public let id: String
    public let text: String
    /// What the text says; nil when it has a field that this app does not know.
    public let ask: Ask?
    public let since: Int64
    /// nil: it ends with its command or its session.
    public let ends: Int64?
    /// How many calls it let through.
    public let uses: Int

    enum CodingKeys: CodingKey { case id, text, ask, since, ends, uses }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        text = try c.decode(String.self, forKey: .text)
        ask = Ask.known(in: c, .ask)
        since = try c.decode(Int64.self, forKey: .since)
        ends = try c.decodeIfPresent(Int64.self, forKey: .ends)
        uses = try c.decode(Int.self, forKey: .uses)
    }

    /// How long it stays open, for example “12 minutes left”.
    public func left(at now: Date) -> String {
        if let ends {
            let seconds = ends - Int64(now.timeIntervalSince1970)
            // Rounded up to minutes, so it never says that no time is left.
            return seconds < 60 ? "less than 1 minute left" : "\(Ask.words((seconds + 59) / 60 * 60)) left"
        }
        guard let ask else { return "open" }
        if ask.scope == .command { return "until the command ends" }
        return ask.session.isEmpty ? "until its token ends" : "until the session ends"
    }

    public var calls: String { uses == 0 ? "no call yet" : uses == 1 ? "1 call" : "\(uses) calls" }
}
