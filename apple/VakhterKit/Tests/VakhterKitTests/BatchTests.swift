import Foundation
import Testing
@testable import VakhterKit

/// Counts how often it asks for a finger.
private final class CountedKey: SigningKey, @unchecked Sendable {
    let key = MemoryKey()
    private(set) var touches = 0
    var publicKey: PublicKey { key.publicKey }

    func sign(_ message: Data, reason: String) async throws -> Data { try await sign([message], reason: reason)[0] }
    func sign(_ messages: [Data], reason: String) async throws -> [Data] {
        touches += 1
        return try await key.sign(messages, reason: reason)
    }
}

@Suite struct BatchTests {
    private struct Example: Decodable { let name: String, batch: BatchOffer, code: String }

    private func all() throws -> BatchOffer {
        try #require(examples("batches.json", as: [Example].self).first { $0.name == "all" }).batch
    }

    private func changes(_ b: BatchOffer) throws -> (ReleaseChange, PolicyChange, SendChange) {
        let send = try #require(b.send)
        let roster = Roster(version: 1, approvers: [], gateways: [.init(name: "server", key: send.to[0].gateway)])
        return (try ReleaseChange(#require(b.release)), try PolicyChange(#require(b.policy).files, after: nil, runs: 0, renames: []),
                try SendChange(send, roster: roster, now: Date(timeIntervalSince1970: TimeInterval(send.ends - 3600))))
    }

    @Test func goAndSwiftShowTheSameCode() throws {
        let all = try examples("batches.json", as: [Example].self)
        #expect(all.count == 10)
        for e in all { #expect(e.batch.code == e.code, "\(e.name)") }
    }

    @Test func oneTouchSignsEachPart() async throws {
        let b = try all(), (release, policy, send) = try changes(b), key = CountedKey()
        let c = try BatchChange(b, release: release, policy: policy, send: send)
        #expect(c.code == b.code)
        let drafts = try c.drafts(gateway: send.send.to[0].gateway, nonce: "n", key: key)
        #expect(drafts.map(\.signed.kind) == [.release, .policy, .send])
        let signatures = try await key.sign(drafts.map(\.signed.message), reason: "")
        #expect(key.touches == 1 && signatures.count == 3)
        for (d, s) in zip(drafts, signatures) { #expect(throws: Never.self) { try d.signed.with(s).check(key.publicKey) } }
    }

    /// The owner must read all that the touch signs.
    @Test func aPartWithNoTextRefusesAll() throws {
        let b = try all(), (release, policy, send) = try changes(b)
        #expect(throws: Failure.self) { try BatchChange(b, release: nil, policy: policy, send: send) }
        #expect(throws: Failure.self) { try BatchChange(b, release: release, policy: nil, send: send) }
        #expect(throws: Failure.self) { try BatchChange(b, release: release, policy: policy, send: nil) }
        let unknown = try JSONDecoder().decode(BatchOffer.self, from: Data(#"{"id":"i","load":"Load 2 secrets: personal 2.","later":{}}"#.utf8))
        #expect(throws: Failure.self) { try BatchChange(unknown, release: nil, policy: nil, send: nil) }
    }

    @Test func aRequestHasItsBatch() throws {
        let r = try JSONDecoder().decode(AppRequest.self, from: Data(
            #"{"nonce":"n","text":"words","expires":5,"batch":{"id":"i","load":"Load 2 secrets: personal 2.","policy":{"files":{},"cas":[]}}}"#.utf8))
        #expect(r.isChange && r.batch?.load == "Load 2 secrets: personal 2." && r.policyOffer != nil)
    }
}
