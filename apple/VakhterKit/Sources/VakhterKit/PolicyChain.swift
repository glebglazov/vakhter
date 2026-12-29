import Foundation

/// What an app signs for a policy change: the files, by their hash, and where
/// they go in the chain.
public struct PolicyBody: Codable, Hashable, Sendable {
    public let version: UInt64
    /// The version before; none for the first one, two after a split.
    public let prev: [Hash]?
    public let files: Hash
}

/// One signed version whose body is well formed. That says nothing about its signer.
public struct PolicyVersion: Link {
    public static let name = "policy version"

    public let signed: Signed
    public let body: PolicyBody
    public let hash: Hash

    public var number: UInt64 { body.version }
    public var prev: [Hash] { body.prev ?? [] }

    public init(_ signed: Signed) throws {
        guard signed.kind == .policy else { throw Failure("This is not a policy.") }
        (self.signed, hash) = (signed, signed.hash)
        body = try decodeStrictly(PolicyBody.self, signed.body)
        try checkForm(of: body, prev: body.prev)
    }

    public func isSigned(by a: Roster.Approver) -> Bool { (try? signed.check(a.approve)) != nil }
}

public typealias PolicyChain = SignedChain<PolicyVersion>

extension SignedChain<PolicyVersion> {
    /// Makes the last of `offered` the newest version. False: it is known already.
    /// It counts when an approver on the roster signed it, or when the roster names it.
    public mutating func take(_ offered: [Signed], _ roster: Roster) throws -> Bool {
        guard !offered.isEmpty else { throw Failure("A policy with no version.") }
        var next = self
        let took = try next.take(offered, counts: { new in
            if new.hash == roster.policy { return }
            guard let signer = roster.approvers.first(where: { $0.approve.id == new.signed.by })
            else { throw Failure("The signer of policy version \(new.number) is not on your list.") }
            try new.signed.check(signer.approve)
        })
        // With no version here, the chain must hold the version that the roster names:
        // somebody could hide the newest.
        if newest == nil, let named = roster.policy, !next.knows(named) {
            throw Failure("Policy version \(next.newest?.number ?? 0) came without the version that your list names.")
        }
        self = next
        return took
    }
}

/// A policy version with its files.
public struct SharedPolicy: Equatable, Sendable {
    public let chain: PolicyChain
    public let files: PolicyFiles
    public let newest: PolicyVersion

    /// nil: there is no version yet.
    public init?(_ chain: PolicyChain, _ files: PolicyFiles) throws {
        guard let newest = chain.newest else { return nil }
        try Self.check(files)
        guard Self.hash(files) == newest.body.files
        else { throw Failure("The files are not those of policy version \(newest.number).") }
        (self.chain, self.files, self.newest) = (chain, files, newest)
    }

    static func hash(_ files: PolicyFiles) -> Hash {
        var all = Data("vakhter policy files 1\n".utf8)
        func add(_ part: Data) {
            withUnsafeBytes(of: UInt64(part.count).bigEndian) { all.append(contentsOf: $0) }
            all.append(part)
        }
        for (path, data) in files.sorted(by: { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }) {
            add(Data(path.utf8))
            add(data)
        }
        return Hash(of: all)
    }

    /// Refuses files that this app cannot show as they are.
    static func check(_ files: PolicyFiles) throws {
        guard !files.isEmpty else { throw Failure("The policy has no file.") }
        for (path, data) in files {
            guard !path.isEmpty, path.utf8.count <= 200, path.utf8.allSatisfy({ (0x20...0x7E).contains($0) }),
                  String(validating: data, as: UTF8.self) != nil
            else { throw Failure("The policy has a file that this app cannot show.") }
        }
        guard files.values.reduce(0, { $0 + $1.count }) <= 1 << 20 else { throw Failure("The policy files are too large.") }
    }
}

/// A policy change that the owner reads and signs, for every gateway.
public struct PolicyChange: Hashable, Sendable {
    public let body: PolicyBody
    public let files: PolicyFiles
    /// The version that `lines` compares with. nil: there is none, so they show
    /// all files.
    public let since: UInt64?
    /// The whole change, in the words of this app.
    public let lines: [String]
    /// What a gateway may have missed.
    let before: [Signed]

    /// The version after `mine`. When a gateway runs `stray`, which does not fit
    /// `mine`, the version comes after both, so it repairs that too. `runs` is the
    /// highest number that a passkey gave a policy before there was an app; a number
    /// that is too high to be true does not count.
    public init(_ files: PolicyFiles, after mine: SharedPolicy?, and stray: SharedPolicy? = nil, runs: UInt64, renames: [Rename]) throws {
        try self.init(files, mine, stray, runs, since: mine, renames)
    }

    /// Repairs the gateways that run `stray`: they get the files of `mine`, and the
    /// lines are what changes there. With no `mine`, the policy stays as it is, and
    /// the lines are all of it.
    public init(repairing stray: SharedPolicy, with mine: SharedPolicy?, renames: [Rename]) throws {
        try self.init((mine ?? stray).files, mine, stray, 0, since: mine == nil ? nil : stray, renames)
    }

    private init(_ files: PolicyFiles, _ mine: SharedPolicy?, _ stray: SharedPolicy?, _ runs: UInt64, since: SharedPolicy?, _ renames: [Rename]) throws {
        try SharedPolicy.check(files)
        let prev = [mine, stray].compactMap(\.?.newest)
        let last = prev.map(\.number).max() ?? (runs < PolicyChain.maxFirst ? runs : 0)
        body = PolicyBody(version: last + 1, prev: prev.isEmpty ? nil : prev.map(\.hash), files: SharedPolicy.hash(files))
        (self.files, self.since) = (files, since?.newest.number)
        lines = PolicyText.lines(from: since?.files, to: files, renames: renames)
        before = (mine?.chain.signed ?? []) + (stray?.chain.signed ?? []).filter { s in !(mine?.chain.signed.contains(s) ?? false) }
    }
}
