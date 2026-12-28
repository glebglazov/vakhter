import Foundation

/// One thing that the owner was asked or signed, as a gateway tells it.
public struct Past: Decodable, Hashable, Sendable {
    /// The same on each gateway for a signed policy or list version.
    public let id: String
    public let kind: String
    public let text: String
    /// What the text says, for the call of a command.
    public let ask: Ask?
    /// nil: the approval came to this gateway from another device or computer.
    public let asked: Int64?
    public let ended: Int64
    public let outcome: String
    public let by: String?

    public enum Outcome { case approved, expired, cancelled, unknown }

    /// A newer gateway can have an outcome that this app does not know.
    public var result: Outcome {
        switch outcome {
        case "approved": .approved
        case "expired": .expired
        case "cancelled": .cancelled
        default: .unknown
        }
    }

    public var isPolicy: Bool { kind == "policy" }
    public var date: Date { Date(timeIntervalSince1970: TimeInterval(ended)) }
    /// Whether each word of the search is somewhere in the entry.
    public func fits(_ search: String) -> Bool {
        let all = [text, ask?.access ?? "", ask?.program ?? "", by ?? ""].joined(separator: "\n")
        return search.split(whereSeparator: \.isWhitespace).allSatisfy { all.localizedStandardContains($0) }
    }

    public var title: String { text.split(separator: "\n").first.map(String.init) ?? "" }
}

extension Past {
    enum CodingKeys: CodingKey { case id, kind, text, ask, asked, ended, outcome, by }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decode(String.self, forKey: .id), kind: try c.decode(String.self, forKey: .kind),
            text: try c.decode(String.self, forKey: .text), ask: Ask.known(in: c, .ask),
            asked: try c.decodeIfPresent(Int64.self, forKey: .asked), ended: try c.decode(Int64.self, forKey: .ended),
            outcome: try c.decode(String.self, forKey: .outcome), by: try c.decodeIfPresent(String.self, forKey: .by))
    }
}

/// An entry of the history of all gateways.
public struct PastEntry: Identifiable, Hashable, Sendable {
    public let past: Past
    /// The gateway that asked, and then the others that took the same version.
    public let gateways: [String]
    public var id: String { past.id }

    /// Joins the histories by gateway name, the newest first. A policy or list
    /// version is on many gateways and was approved once, so it is one entry: the
    /// one of the gateway that asked, or else the first that had it.
    public static func join(_ all: [String: [Past]]) -> [PastEntry] {
        var byID: [String: [(gateway: String, past: Past)]] = [:]
        for (g, list) in all { for p in list { byID[p.id, default: []].append((g, p)) } }
        return byID.values.map { same in
            let s = same.sorted {
                ($0.past.asked == nil ? 1 : 0, $0.past.ended, $0.gateway) < ($1.past.asked == nil ? 1 : 0, $1.past.ended, $1.gateway)
            }
            return PastEntry(past: s[0].past, gateways: s.map(\.gateway))
        }
        .sorted { ($0.past.ended, $0.id) > ($1.past.ended, $1.id) }
    }
}
