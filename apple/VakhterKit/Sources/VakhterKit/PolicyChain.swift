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

    /// Nobody can use up the numbers: a first version starts below this, and each
    /// later one is one higher than those that it names, which must be there.
    static let maxFirst: UInt64 = 1_000_000_000

    public var number: UInt64 { body.version }
    var prev: [Hash] { body.prev ?? [] }

    init(_ signed: Signed) throws {
        guard signed.kind == .policy else { throw Failure("This is not a policy.") }
        (self.signed, hash) = (signed, signed.hash)
        body = try decodeStrictly(PolicyBody.self, signed.body)
        // It has only a number and hashes, so an app writes it in one way but for the
        // order of the fields. Go refuses all others, so this app must too.
        guard body.prev != [], signed.body.sorted() == (try JSONEncoder().encode(body)).sorted()
        else { throw Failure("Policy version \(body.version) is not in the form that an app writes.") }
        let prev = body.prev ?? []
        guard body.version > 0 else { throw Failure("Policy versions start at 1.") }
        guard !prev.isEmpty || body.version <= Self.maxFirst
        else { throw Failure("The number \(body.version) is too high for a first policy version.") }
        guard signed.sig.count <= 80 else { throw Failure("The signature of policy version \(body.version) is too long.") }
        guard prev.count <= 2, Set(prev).count == prev.count
        else { throw Failure("Policy version \(body.version) names wrong versions before it.") }
    }

    public func isSigned(by a: Roster.Approver) -> Bool { (try? signed.check(a.approve)) != nil }

    func checkNumber(after numbers: [UInt64]) throws {
        guard let highest = numbers.max(), number - 1 != highest else { return }
        throw Failure("Policy version \(number) has the wrong number after version \(highest).")
    }
}

/// The newest policy version, which is the last one, and the versions that led to
/// it, each one after those that it names. All that a version names is there. Go has the same in internal/sharedpolicy.
public struct PolicyChain: Equatable, Sendable {
    public private(set) var versions: [PolicyVersion]

    public init() { versions = [] }

    /// Reads a chain that was taken before.
    public init(_ signed: [Signed]) throws { versions = try signed.map(PolicyVersion.init) }

    public var newest: PolicyVersion? { versions.last }
    public var signed: [Signed] { versions.map(\.signed) }

    public func knows(_ hash: Hash) -> Bool { versions.contains { $0.hash == hash } }

    /// Refuses a chain that no gateway would take from a next version: one that
    /// lacks a version, or has a wrong number.
    public func checkWhole() throws {
        var numbers: [Hash: UInt64] = [:]
        for v in versions {
            let before = try v.prev.map { p in
                guard let n = numbers[p] else { throw Failure("Policy version \(v.number) came without the versions before it.") }
                return n
            }
            try v.checkNumber(after: before)
            numbers[v.hash] = v.number
        }
    }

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
        var comesAfter = false, named = here != nil || roster.policy == nil, whole = true
        var added: [PolicyVersion] = [], walk = [new], seen: Set = [new.hash]
        while !walk.isEmpty {
            let v = walk.removeFirst()
            added.append(v)
            if v.hash == roster.policy { named = true }
            if v.prev.isEmpty, here == nil { comesAfter = true }
            for p in v.prev {
                guard let before = byHash[p] else { whole = false; continue }
                if p == here?.hash { comesAfter = true }
                if !knows(p), seen.insert(p).inserted { walk.append(before) }
            }
            if whole { try v.checkNumber(after: v.prev.compactMap { byHash[$0]?.number }) }
        }
        guard comesAfter else {
            throw Failure(here.map { "Policy version \(new.number) does not come after version \($0.number), which is here." }
                ?? "Policy version \(new.number) came without the versions before it.")
        }
        guard whole else { throw Failure("Policy version \(new.number) came without the versions before it.") }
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
        let last = prev.map(\.number).max() ?? (runs < PolicyVersion.maxFirst ? runs : 0)
        body = PolicyBody(version: last + 1, prev: prev.isEmpty ? nil : prev.map(\.hash), files: SharedPolicy.hash(files))
        (self.files, self.since) = (files, since?.newest.number)
        lines = PolicyText.lines(from: since?.files, to: files, renames: renames)
        before = (mine?.chain.signed ?? []) + (stray?.chain.signed ?? []).filter { s in !(mine?.chain.signed.contains(s) ?? false) }
    }
}
