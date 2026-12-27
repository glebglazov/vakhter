import CryptoKit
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
public struct PolicyVersion: Equatable, Sendable {
    public let signed: Signed
    public let body: PolicyBody
    public let hash: Hash

    public var number: UInt64 { body.version }
    var prev: [Hash] { body.prev ?? [] }

    init(_ signed: Signed) throws {
        guard signed.kind == .policy else { throw Failure("This is not a policy.") }
        (self.signed, hash) = (signed, signed.hash)
        body = try decodeStrictly(PolicyBody.self, signed.body)
        let prev = body.prev ?? []
        guard body.version > 0 else { throw Failure("Policy versions start at 1.") }
        guard prev.count <= 2, Set(prev).count == prev.count
        else { throw Failure("Policy version \(body.version) names wrong versions before it.") }
    }
}

/// The newest policy version, which is the last one, and the versions that led to
/// it, each one after those that it names. Go has the same in internal/sharedpolicy.
public struct PolicyChain: Equatable, Sendable {
    public private(set) var versions: [PolicyVersion]

    public init() { versions = [] }

    /// Reads a chain that was taken before.
    public init(_ signed: [Signed]) throws { versions = try signed.map(PolicyVersion.init) }

    public var newest: PolicyVersion? { versions.last }
    public var signed: [Signed] { versions.map(\.signed) }

    /// `hash` is in the chain, or it is the other side of a split that the chain
    /// repaired. Both are old news.
    public func knows(_ hash: Hash) -> Bool { versions.contains { $0.hash == hash || $0.prev.contains(hash) } }

    /// Makes the last of `offered` the newest version. False: it is known already.
    ///
    /// Only the newest one needs a signer that counts, for it names the ones
    /// before it by their hashes, and its signer had them. It counts when an
    /// approver on the roster signed it, or when the roster names it.
    public mutating func take(_ offered: [Signed], _ roster: Roster) throws -> Bool {
        let all = try offered.map(PolicyVersion.init)
        guard let new = all.last else { throw Failure("A policy with no version.") }
        if knows(new.hash) { return false }
        if new.hash != roster.policy {
            guard let signer = roster.approvers.first(where: { $0.approve.id == new.signed.by })
            else { throw Failure("The signer of policy version \(new.number) is not on your list.") }
            try new.signed.check(signer.approve)
        }

        let byHash = Dictionary((versions + all).map { ($0.hash, $0) }, uniquingKeysWith: { $1 })
        let here = newest
        // With no version here, a chain counts from its first version on, and it must
        // hold the version that the roster names: somebody could hide the newest.
        var comesAfter = false, named = here != nil || roster.policy == nil
        var added: [PolicyVersion] = [], walk = [new], seen: Set = [new.hash]
        while !walk.isEmpty {
            let v = walk.removeFirst()
            added.append(v)
            if v.hash == roster.policy { named = true }
            if v.prev.isEmpty, here == nil { comesAfter = true }
            for p in v.prev {
                if p == roster.policy { named = true }
                guard let before = byHash[p] else { continue } // the other side of a split
                // After a split, the other side can be further on, so a gap is right there.
                guard v.number > before.number, v.prev.count == 2 || v.number - before.number == 1
                else { throw Failure("Policy version \(v.number) has the wrong number after version \(before.number).") }
                if p == here?.hash { comesAfter = true }
                if !versions.contains(where: { $0.hash == p }), seen.insert(p).inserted { walk.append(before) }
            }
        }
        guard comesAfter else {
            throw Failure(here.map { "Policy version \(new.number) does not come after version \($0.number), which is here." }
                ?? "Policy version \(new.number) came without the versions before it.")
        }
        guard named else { throw Failure("Policy version \(new.number) came without the version that your list names.") }
        // A version has a higher number than those that it names.
        versions += added.dropFirst().sorted { $0.number < $1.number } + [new]
        return true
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
    /// highest number that a passkey gave a policy before there was an app.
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
        let last = prev.map(\.number).max() ?? runs
        guard last < UInt64(Int64.max) else { throw Failure("The number of the policy version is wrong.") }
        body = PolicyBody(version: last + 1, prev: prev.isEmpty ? nil : prev.map(\.hash), files: SharedPolicy.hash(files))
        (self.files, self.since) = (files, since?.newest.number)
        lines = PolicyText.lines(from: since?.files, to: files, renames: renames)
        before = (mine?.chain.signed ?? []) + (stray?.chain.signed ?? []).filter { s in !(mine?.chain.signed.contains(s) ?? false) }
    }
}
