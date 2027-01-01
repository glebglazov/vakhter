import Foundation

/// The secrets that lead gateways may bring to other gateways, and until when. The
/// app signs it, and each receiver checks it and takes it once. Go has the same in
/// internal/approval.
public struct Send: Codable, Hashable, Sendable {
    public struct Receiver: Codable, Hashable, Sendable {
        public let gateway: GatewayKey
        public let secrets: [String] // tool/secret, sorted
    }

    /// How long a send is good at most, and how far two clocks may be apart.
    private static let good = 24 * 3600.0, skew = 5 * 60.0

    public let id: String
    public let ends: Int64 // in Unix seconds
    public let to: [Receiver]

    /// Refuses a send that no gateway takes, or that could say two things.
    func check(_ now: Date) throws {
        let left = Date(timeIntervalSince1970: TimeInterval(ends)).timeIntervalSince(now)
        guard !id.isEmpty, id.utf8.count <= 64 else { throw Failure("The send has no ID.") }
        guard left > 0 else { throw Failure("The send is too old.") }
        guard left <= Self.good + Self.skew else { throw Failure("The send is good for more than 24 hours.") }
        guard !to.isEmpty, Set(to.map(\.gateway)).count == to.count else { throw Failure("The send names no computer, or one computer twice.") }
        for r in to {
            guard !r.secrets.isEmpty, zip(r.secrets, r.secrets.dropFirst()).allSatisfy({ $0.utf8.lexicographicallyPrecedes($1.utf8) })
            else { throw Failure("The secrets of the send are missing, twice there or not sorted.") }
            guard r.secrets.allSatisfy({ $0.utf8.allSatisfy(Self.isShown) }) else { throw Failure("The send has a secret with a strange name.") }
        }
    }

    private static func isShown(_ c: UInt8) -> Bool {
        UnicodeScalar(c).properties.isAlphabetic && c < 0x80 || (0x30...0x39).contains(c) || "._-/".utf8.contains(c)
    }
}

/// A send that the owner reads and signs, with the names of this device's own list.
public struct SendChange: Hashable, Sendable {
    public struct Receiver: Hashable, Sendable {
        public let name: String
        public let secrets: [String]
    }

    public let send: Send
    public let receivers: [Receiver]

    public init(_ send: Send, roster: Roster, now: Date = .now) throws {
        try send.check(now)
        self.send = send
        receivers = try send.to.map { r in
            guard let g = roster.gateways.first(where: { $0.key == r.gateway }) else {
                throw Failure("The secrets go to a computer that is not on your list.")
            }
            return Receiver(name: g.name, secrets: r.secrets)
        }
    }

    public var ends: Date { Date(timeIntervalSince1970: TimeInterval(send.ends)) }

    public var names: String { receivers.map(\.name).formatted(.list(type: .and).locale(Locale(identifier: "en"))) }
}
