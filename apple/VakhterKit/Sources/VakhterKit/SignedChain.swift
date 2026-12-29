import Foundation

/// A signed version of one kind, such as a policy version. It names the versions
/// before it: none for the first one, two after a split.
public protocol Link: Equatable, Sendable {
    /// What a message calls it, in lower case.
    static var name: String { get }
    var signed: Signed { get }
    var hash: Hash { get }
    var number: UInt64 { get }
    var prev: [Hash] { get }
    init(_ signed: Signed) throws
}

extension Link {
    static var title: String { name.prefix(1).uppercased() + name.dropFirst() }

    /// Refuses a body that is not well formed. That says nothing about its signer.
    func checkForm(of body: some Encodable, prev: [Hash]?) throws {
        // It has only a number and hashes, so an app writes it in one way but for the
        // order of the fields. Go refuses all others, so this app must too.
        guard prev != [], signed.body.sorted() == (try JSONEncoder().encode(body)).sorted()
        else { throw Failure("\(Self.title) \(number) is not in the form that an app writes.") }
        let prev = prev ?? []
        guard number > 0 else { throw Failure("\(Self.title)s start at 1.") }
        guard !prev.isEmpty || number <= SignedChain<Self>.maxFirst
        else { throw Failure("The number \(number) is too high for a first \(Self.name).") }
        guard signed.sig.count <= 80 else { throw Failure("The signature of \(Self.name) \(number) is too long.") }
        guard prev.count <= 2, Set(prev).count == prev.count
        else { throw Failure("\(Self.title) \(number) names wrong versions before it.") }
    }

    func checkNumber(after numbers: [UInt64]) throws {
        guard let highest = numbers.max(), number - 1 != highest else { return }
        throw Failure("\(Self.title) \(number) has the wrong number after version \(highest).")
    }
}

/// The newest version, which is the last one, and the versions that led to it, each
/// one after those that it names. All that a version names is there. Go has the same
/// in internal/chain.
public struct SignedChain<Version: Link>: Equatable, Sendable {
    public private(set) var versions: [Version]

    /// Nobody can use up the numbers: a first version starts below this, and each
    /// later one is one higher than those that it names, which must be there.
    static var maxFirst: UInt64 { 1_000_000_000 }

    public init() { versions = [] }

    /// Reads a chain that was taken before.
    public init(_ signed: [Signed]) throws { versions = try signed.map(Version.init) }

    public var newest: Version? { versions.last }
    public var signed: [Signed] { versions.map(\.signed) }

    public func knows(_ hash: Hash) -> Bool { versions.contains { $0.hash == hash } }

    /// Refuses a chain that no gateway would take from a next version: one that
    /// lacks a version, or has a wrong number.
    public func checkWhole() throws {
        var numbers: [Hash: UInt64] = [:]
        for v in versions {
            let before = try v.prev.map { p in
                guard let n = numbers[p] else { throw Failure("\(Version.title) \(v.number) came without the versions before it.") }
                return n
            }
            try v.checkNumber(after: before)
            numbers[v.hash] = v.number
        }
    }

    /// Makes the last of `offered` the newest version. False: it is known already.
    ///
    /// Only the newest one needs a signer that counts, for it names the ones before
    /// it by their hashes, and its signer had them. `counts` refuses a wrong signer.
    mutating func take(_ offered: [Signed], counts: (Version) throws -> Void) throws -> Bool {
        let all = try offered.map(Version.init)
        guard let new = all.last else { throw Failure("No version was offered.") }
        if knows(new.hash) { return false }
        try counts(new)

        let byHash = Dictionary((versions + all).map { ($0.hash, $0) }, uniquingKeysWith: { $1 })
        let here = newest
        // With no version here, a chain counts from its first version on.
        var comesAfter = false, whole = true
        var added: [Version] = [], walk = [new], seen: Set = [new.hash]
        while !walk.isEmpty {
            let v = walk.removeFirst()
            added.append(v)
            if v.prev.isEmpty, here == nil { comesAfter = true }
            for p in v.prev {
                guard let before = byHash[p] else { whole = false; continue }
                if p == here?.hash { comesAfter = true }
                if !knows(p), seen.insert(p).inserted { walk.append(before) }
            }
            if whole { try v.checkNumber(after: v.prev.compactMap { byHash[$0]?.number }) }
        }
        guard comesAfter else {
            throw Failure(here.map { "\(Version.title) \(new.number) does not come after version \($0.number), which is here." }
                ?? "\(Version.title) \(new.number) came without the versions before it.")
        }
        guard whole else { throw Failure("\(Version.title) \(new.number) came without the versions before it.") }
        // A version has a higher number than those that it names.
        versions += added.dropFirst().sorted { $0.number < $1.number } + [new]
        return true
    }
}
