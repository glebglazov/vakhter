import Foundation

/// One thing that the owner was asked or signed, as a gateway tells it.
public struct Past: Decodable, Hashable, Sendable {
    /// The same on each gateway for a signed policy or list version.
    public let id: String
    public let kind: String
    public let text: String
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
    public var title: String { text.split(separator: "\n").first.map(String.init) ?? "" }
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
