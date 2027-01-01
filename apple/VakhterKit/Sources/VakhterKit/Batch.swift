import Foundation

/// All that waits at one time on a gateway, for one touch. Go has the same in
/// internal/approve.
public struct BatchOffer: Decodable, Hashable, Sendable {
    public let id: String
    public let release: ReleaseOffer?
    public let policy: PolicyOffer?
    public let send: Send?
    /// Which secrets that gateway loads now, in its own words.
    public let load: String?
    /// Who asked, in the words of the gateway.
    public let askedBy: String?

    /// A newer gateway sent something that this app cannot show.
    let hasUnknown: Bool

    private enum CodingKeys: String, CodingKey, CaseIterable { case id, release, policy, send, load, askedBy = "asked_by" }

    private struct AnyKey: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        release = try c.decodeIfPresent(ReleaseOffer.self, forKey: .release)
        policy = try c.decodeIfPresent(PolicyOffer.self, forKey: .policy)
        send = try c.decodeIfPresent(Send.self, forKey: .send)
        load = try c.decodeIfPresent(String.self, forKey: .load)
        askedBy = try c.decodeIfPresent(String.self, forKey: .askedBy)
        let known = Set(CodingKeys.allCases.map(\.rawValue))
        hasUnknown = try decoder.container(keyedBy: AnyKey.self).allKeys.contains { !known.contains($0.stringValue) }
    }

    /// The 16 hex digits that the owner compares with those in the terminal. They are
    /// over each value with its length before it, so Go and Swift need not write the
    /// same JSON.
    public var code: String {
        var all = Data()
        func add(_ s: String) {
            withUnsafeBytes(of: UInt64(s.utf8.count).bigEndian) { all.append(contentsOf: $0) }
            all.append(Data(s.utf8))
        }
        ["vakhter batch 1", id].forEach(add)
        if let release { ["release", release.content.hash.description].forEach(add) }
        if let policy { ["policy", SharedPolicy.hash(policy.files).description].forEach(add) }
        if let send {
            ["send", send.id, String(send.ends), String(send.to.count)].forEach(add)
            for r in send.to { ([r.gateway.description, String(r.secrets.count)] + r.secrets).forEach(add) }
        }
        if let load { ["load", load].forEach(add) }
        return String(Hash(of: all).description.prefix(16))
    }
}

/// A batch that the owner reads and signs, in the words of the app.
public struct BatchChange: Hashable, Sendable {
    public let release: ReleaseChange?
    public let policy: PolicyChange?
    public let send: SendChange?
    public let load: String?
    public let code: String

    /// The changes are those of the parts of `offer`. One that is missing refuses all,
    /// for the owner must read each part that the touch signs.
    public init(_ offer: BatchOffer, release: ReleaseChange?, policy: PolicyChange?, send: SendChange?) throws {
        guard !offer.hasUnknown else { throw Failure("The request has a part that this app does not know. Install the new version of the app.") }
        guard (offer.release == nil) == (release == nil), (offer.policy == nil) == (policy == nil), (offer.send == nil) == (send == nil)
        else { throw Failure("A part of the request has no text.") }
        guard release != nil || policy != nil || send != nil || offer.load != nil else { throw Failure("The request has no part that this app knows.") }
        (self.release, self.policy, self.send) = (release, policy, send)
        (load, code) = (offer.load, offer.code)
    }

    /// One text for each part, for one touch.
    func drafts(gateway: GatewayKey, nonce: String, key: any SigningKey) throws -> [(signed: Signed, before: [Signed])] {
        var out: [(Signed, [Signed])] = []
        if let release { out.append((try .draft(.release, release.body, key: key), release.before)) }
        if let policy { out.append((try .draft(.policy, policy.body, key: key), policy.before)) }
        if let send { out.append((try .draft(.send, send.send, key: key), [])) }
        if let load { out.append((try .draft(.request, Request(gateway: gateway, nonce: nonce, text: load), key: key), [])) }
        return out
    }
}
