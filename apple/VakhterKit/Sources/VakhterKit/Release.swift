import Foundation

/// What a release brings. The app shows all of it, and Go has the same in
/// internal/release.
public struct ReleaseContent: Decodable, Hashable, Sendable {
    public struct File: Decodable, Hashable, Sendable {
        public let hash: Hash
        public let size: Int64
    }

    public let commit: String
    public let time: Int64 // of the commit, in Unix seconds
    public let changes: [String]? // the newest first
    public let files: [String: File] // by target, for example “linux/amd64”

    public var date: Date { Date(timeIntervalSince1970: TimeInterval(time)) }

    /// The targets in their order in the hash.
    public var targets: [String] { files.keys.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) } }

    /// Over each value with its length before it, so Go and Swift need not write
    /// the same JSON.
    public var hash: Hash {
        var all = Data()
        func add(_ s: String) {
            withUnsafeBytes(of: UInt64(s.utf8.count).bigEndian) { all.append(contentsOf: $0) }
            all.append(Data(s.utf8))
        }
        add("vakhter release 1")
        add(commit)
        add(String(time))
        add(String(changes?.count ?? 0))
        for c in changes ?? [] { add(c) }
        add(String(files.count))
        for t in targets {
            add(t)
            add(files[t]!.hash.description)
            add(String(files[t]!.size))
        }
        return Hash(of: all)
    }

    /// The 16 hex digits that the owner compares with those in the terminal.
    public var code: String { String(hash.description.prefix(16)) }

    /// Refuses a content that no gateway takes, or that looks like another one.
    func check() throws {
        guard commit.utf8.count == 40, commit.utf8.allSatisfy(Self.isHex), time > 0 else { throw Failure("The release names no commit.") }
        guard !files.isEmpty, files.values.allSatisfy({ $0.size > 0 }) else { throw Failure("The release has no program.") }
        guard files.keys.allSatisfy({ $0.utf8.allSatisfy { (0x21...0x7E).contains($0) } }) else { throw Failure("The release has a program for an unknown computer.") }
    }

    private static func isHex(_ c: UInt8) -> Bool { (0x30...0x39).contains(c) || (0x61...0x66).contains(c) }
}

/// What an iPhone or iPad signs: the content, by its hash, and where it goes in
/// the chain.
public struct ReleaseBody: Codable, Hashable, Sendable {
    public let number: UInt64
    /// The release before; none for the first one, two after a split.
    public let prev: [Hash]?
    public let content: Hash
}

/// One signed release whose body is well formed. That says nothing about its signer.
public struct ReleaseVersion: Link {
    public static let name = "release"

    public let signed: Signed
    public let body: ReleaseBody
    public let hash: Hash

    public var number: UInt64 { body.number }
    public var prev: [Hash] { body.prev ?? [] }

    public init(_ signed: Signed) throws {
        guard signed.kind == .release else { throw Failure("This is not a release.") }
        (self.signed, hash) = (signed, signed.hash)
        body = try decodeStrictly(ReleaseBody.self, signed.body)
        try checkForm(of: body, prev: body.prev)
    }
}

public typealias ReleaseChain = SignedChain<ReleaseVersion>

/// A release that waits on a gateway.
public struct ReleaseOffer: Decodable, Hashable, Sendable {
    public let content: ReleaseContent
    /// The releases of that gateway.
    public let chain: [Signed]?
    /// The releases of another gateway, when they do not fit. The new release
    /// comes after both.
    public let stray: [Signed]?
}

/// A release that the owner reads and signs, for every computer.
public struct ReleaseChange: Hashable, Sendable {
    public let body: ReleaseBody
    public let content: ReleaseContent
    /// The whole changes, with each character that would not show as itself.
    public let changes: [String]
    /// What a gateway may have missed.
    let before: [Signed]

    public init(_ offer: ReleaseOffer) throws {
        try offer.content.check()
        let chain = try ReleaseChain(offer.chain ?? [])
        try chain.checkWhole()
        // The stray one comes from another computer, which must not stop a release.
        var stray = (try? ReleaseChain(offer.stray ?? [])) ?? ReleaseChain()
        if (try? stray.checkWhole()) == nil { stray = ReleaseChain() }
        var last = [chain.newest].compactMap(\.self)
        if let other = stray.newest, !chain.knows(other.hash) { last.append(other) }
        content = offer.content
        body = ReleaseBody(number: (last.map(\.number).max() ?? 0) + 1, prev: last.isEmpty ? nil : last.map(\.hash), content: content.hash)
        changes = (content.changes ?? []).map { PolicyText.escape(Array($0.utf8)) }
        before = chain.signed + stray.signed.filter { !chain.signed.contains($0) }
    }
}

/// What a gateway says of its program.
public struct ProgramState: Decodable, Hashable, Sendable {
    public struct Upgrade: Decodable, Hashable, Sendable {
        public let release: UInt64?
        public let outcome: String?
        public let reason: String?
    }

    public let commit: String?
    public let time: Int64?
    /// It has changes that are in no commit.
    public let modified: Bool?
    /// The number of the newest release that the gateway has.
    public let release: UInt64?
    /// How the last release ended there; nil: that computer installs none.
    public let upgrade: Upgrade?

    /// The version in a line of a list. `newest` is the time of the newest program.
    public func title(newest: Int64) -> String {
        guard let commit, !commit.isEmpty else { return "Version unknown" }
        let when = time.map { " of " + Date(timeIntervalSince1970: TimeInterval($0)).formatted(date: .abbreviated, time: .shortened) } ?? ""
        return "Version \(commit.prefix(7))\(when)" + (modified ?? false ? ", with changes that are in no commit" : "") + ((time ?? newest) < newest ? ", not the newest" : "")
    }

    /// What the owner must know about the last release there; nil: nothing.
    public var note: String? {
        guard let release, release > 0 else { return nil }
        guard let upgrade else { return "This computer cannot install release \(release) by itself. Run “sudo vakhter setup” there." }
        let done = upgrade.release ?? 0, why = upgrade.reason ?? ""
        if done < release { return "Release \(release) waits to be installed." }
        switch upgrade.outcome {
        case "installed": return why.isEmpty ? nil : "Release \(done) runs, but a part of it failed. \(said(why))"
        case "went-back": return "Release \(done) did not start, so the old version runs again. \(said(why))"
        case "refused": return "Release \(done) is not installed. \(said(why))"
        default: return nil // a newer vakhter can have another end
        }
    }
}
