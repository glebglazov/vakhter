import Foundation

/// The signed list of the approvers and the gateways of one owner. The rules are
/// those of `internal/roster` in Go, and the tests of both read the same examples.
public struct Roster: Codable, Equatable, Sendable {
    public enum ApproverKind: String, Codable, Sendable {
        case phone // an iPhone or iPad: also changes the roster
        case mac // approves requests and the policy only
    }

    public struct Approver: Codable, Hashable, Sendable {
        public let name: String
        public let kind: ApproverKind
        public let approve: PublicKey
        public let read: PublicKey

        public init(name: String, kind: ApproverKind, approve: PublicKey, read: PublicKey) {
            (self.name, self.kind, self.approve, self.read) = (name, kind, approve, read)
        }
    }

    public struct Gateway: Codable, Hashable, Sendable {
        public let name: String
        public let key: GatewayKey

        public init(name: String, key: GatewayKey) { (self.name, self.key) = (name, key) }
    }

    public var version: UInt64
    /// The version before; two after a split.
    public var prev: [Hash]?
    /// The newest policy that the signer knew.
    public var policy: Hash?
    public var approvers: [Approver]
    public var gateways: [Gateway]

    public init(version: UInt64, prev: [Hash]? = nil, policy: Hash? = nil, approvers: [Approver], gateways: [Gateway]) {
        (self.version, self.prev, self.policy, self.approvers, self.gateways) = (version, prev, policy, approvers, gateways)
    }

    /// Says why no gateway would take this roster, before a person signs it.
    public func check() throws {
        guard version > 0 else { throw Failure("Versions of the list start at 1.") }
        let before = prev ?? []
        guard version == 1 ? before.isEmpty : (before.count == 1 || before.count == 2 && before[0] != before[1])
        else { throw Failure("The list does not name the version before it.") }
        var names = Set<String>(), keys = Set<PublicKey>()
        for a in approvers {
            guard Self.isShown(a.name) else { throw Failure("\(named(a.name)) is not a good name for a device.") }
            guard names.insert(a.name).inserted else { throw Failure("Two devices have the name \(named(a.name)).") }
            // The read key works with no face or finger, so it must never be an approve key too.
            guard keys.insert(a.approve).inserted, keys.insert(a.read).inserted
            else { throw Failure("A key of \(named(a.name)) is on the list twice.") }
        }
        guard approvers.contains(where: { $0.kind == .phone })
        else { throw Failure("The list needs one iPhone or iPad, or nobody can change it again.") }
        for (i, g) in gateways.enumerated() {
            guard Self.isGatewayName(g.name) else { throw Failure("\(named(g.name)) is not the name of a computer.") }
            guard !gateways[..<i].contains(where: { $0.name == g.name || $0.key == g.key })
            else { throw Failure("Two computers have the name or the key of \(named(g.name)).") }
        }
    }

    /// One label of a DNS name: it goes into the address of the gateway.
    static func isGatewayName(_ s: String) -> Bool {
        s.wholeMatch(of: /[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?/) != nil
    }

    /// A name that a person can read as it is: no control character, and none
    /// that hides or turns the text around it.
    static func isShown(_ s: String) -> Bool {
        guard !s.isEmpty, s.utf8.count <= 64, s.first != " ", s.last != " " else { return false }
        return s.unicodeScalars.allSatisfy { c in
            switch c.properties.generalCategory {
            case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator: false
            case .spaceSeparator: c == " "
            default: true
            }
        }
    }
}

/// One version of the roster that passed its checks.
public struct Version: Equatable, Sendable {
    public let signed: Signed
    public let roster: Roster
    public var hash: Hash { signed.hash }

    private init(reading signed: Signed) throws {
        guard signed.kind == .roster else { throw Failure("This is not a list of devices and computers.") }
        self.signed = signed
        roster = try decodeStrictly(Roster.self, signed.body)
        try roster.check()
    }

    /// Reads version 1, which a phone on it signed. That does not say whose phone
    /// it is.
    public init(first signed: Signed) throws {
        try self.init(reading: signed)
        guard roster.version == 1 else { throw Failure("Version \(roster.version) cannot be the first one.") }
        try checkSigner(of: signed)
    }

    /// Reads the version after this one. A phone of this one must have signed it.
    public func accept(_ next: Signed) throws -> Version {
        try checkSigner(of: next)
        let v = try Version(reading: next)
        guard let prev = v.roster.prev, prev.contains(hash)
        else { throw Failure("Version \(v.roster.version) does not come after version \(roster.version).") }
        // After a split, the other side can be further on, so a gap is right there.
        guard v.roster.version > roster.version, prev.count == 2 || v.roster.version == roster.version + 1
        else { throw Failure("Version \(v.roster.version) has the wrong number after version \(roster.version).") }
        return v
    }

    private func checkSigner(of signed: Signed) throws {
        guard let signer = roster.approvers.first(where: { $0.approve.id == signed.by })
        else { throw Failure("The signer of the list is not on it.") }
        guard signer.kind == .phone else { throw Failure("Only an iPhone or iPad may change the list.") }
        try signed.check(signer.approve)
    }
}

/// All versions of the roster, the first one first. It is never empty.
public struct Chain: Equatable, Sendable {
    public private(set) var versions: [Version]

    public init(_ signed: [Signed]) throws {
        guard let first = signed.first else { throw Failure("The list has no version.") }
        versions = [try Version(first: first)]
        for s in signed.dropFirst() { try append(s) }
    }

    public var newest: Version { versions[versions.count - 1] }
    public var roster: Roster { newest.roster }
    public var signed: [Signed] { versions.map(\.signed) }

    public mutating func append(_ next: Signed) throws { versions.append(try newest.accept(next)) }

    /// What to do when a gateway sends versions that this chain does not have.
    public enum Difference: Equatable {
        case took // this chain has them now
        case send([Signed]) // the gateway is behind: it needs these
        case split(Chain) // both have a version that the other one refuses
    }

    /// Compares with the answer of a gateway to a pull: the versions after the
    /// newest one here, or all of them when the gateway does not know that one.
    public mutating func meet(_ theirs: [Signed]) throws -> Difference {
        if let first = theirs.first, (try? newest.accept(first)) != nil {
            var next = self
            for s in theirs { try next.append(s) }
            self = next
            return .took
        }
        let other = try Chain(theirs)
        if let i = versions.firstIndex(where: { $0.hash == other.newest.hash }) {
            return .send(Array(signed[(i + 1)...]))
        }
        // One side has the version that repairs a split.
        if let repair = signed.lastIndex(where: { (try? other.newest.accept($0)) != nil }) {
            return .send(Array(signed[repair...]))
        }
        if let repair = theirs.lastIndex(where: { (try? newest.accept($0)) != nil }) {
            var next = self
            for s in theirs[repair...] { try next.append(s) }
            self = next
            return .took
        }
        guard other.versions[0].hash == versions[0].hash
        else { throw Failure("This computer has the list of another owner, or a new one after a reset.") }
        return .split(other)
    }

    /// The policy that the next roster names. It says that everything up to this
    /// policy is good, so it never goes back to an older one.
    private func names(_ policy: PolicyChain?) -> Hash? {
        guard let policy, let newest = policy.newest else { return roster.policy }
        return roster.policy.map(policy.knows) ?? true ? newest.hash : roster.policy
    }

    /// The version after the newest one, for a change. It names the newest policy
    /// that this app knows.
    public func next(knowing policy: PolicyChain? = nil, _ change: (inout Roster) -> Void) throws -> Roster {
        var r = roster
        r.policy = names(policy)
        change(&r)
        (r.version, r.prev) = (r.version + 1, [newest.hash])
        try r.check()
        return r
    }

    /// Gives an approver another name. It keeps its keys, so it needs no new pairing.
    public func next(knowing policy: PolicyChain? = nil, renaming approver: Roster.Approver, to name: String) throws -> Roster {
        try next(knowing: policy) { r in
            r.approvers = r.approvers.map {
                $0.approve == approver.approve ? .init(name: name, kind: $0.kind, approve: $0.approve, read: $0.read) : $0
            }
        }
    }

    /// The version that repairs a split. It has what either side added, and not
    /// what either side took off.
    public func repair(with other: Chain, knowing policy: PolicyChain? = nil) throws -> Roster {
        let shared = zip(versions, other.versions).filter { $0.hash == $1.hash }.last?.0.roster
        func merge<T: Hashable, Key: Hashable>(_ list: KeyPath<Roster, [T]>, key: (T) -> Key, same: (T, T) -> Bool) -> [T] {
            let before = Set(shared?[keyPath: list] ?? []), theirs = other.roster[keyPath: list], mine = roster[keyPath: list]
            // By key: one side can give a new name to what the other side took off.
            let off = Set(before.map(key)).subtracting(Set(mine.map(key)).intersection(theirs.map(key)))
            let ours = mine.filter { !off.contains(key($0)) && (!before.contains($0) || theirs.contains($0)) }
            let added = theirs.filter { t in !off.contains(key(t)) && !before.contains(t) && !ours.contains { same($0, t) } }
            return ours + added
        }
        let r = Roster(
            version: max(roster.version, other.roster.version) + 1, prev: [newest.hash, other.newest.hash], policy: names(policy),
            approvers: merge(\.approvers, key: \.approve) { $0.name == $1.name || $0.approve == $1.approve },
            gateways: merge(\.gateways, key: \.key) { $0.name == $1.name || $0.key == $1.key })
        try r.check()
        return r
    }
}
