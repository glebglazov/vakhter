import Foundation
import Testing
@testable import VakhterKit

/// Reads the examples that the Go tests wrote and read too.
func examples<T: Decodable>(_ name: String, as type: T.Type = T.self) throws -> T {
    let folder = URL(filePath: #filePath).appending(path: "../../../../../testdata/approval").standardized
    return try JSONDecoder().decode(type, from: Data(contentsOf: folder.appending(path: name)))
}

struct Envelope: Decodable {
    let name: String
    let key: PublicKey
    let signed: Raw
    let message: Data
    let hash: Hash
    let good: Bool

    // The kind can be one that no version knows, so it is text here.
    struct Raw: Decodable { let kind: String; let body: Data; let by: Hash; let sig: Data }
}

@Test func envelopes() throws {
    let all: [Envelope] = try examples("envelopes.json")
    #expect(all.count == 8)
    for e in all {
        guard let kind = Kind(rawValue: e.signed.kind) else {
            #expect(!e.good, "\(e.name)")
            continue
        }
        let s = Signed(kind: kind, body: e.signed.body, by: e.signed.by, sig: e.signed.sig)
        #expect(s.message == e.message, "\(e.name)")
        #expect(s.hash == e.hash, "\(e.name)")
        #expect(((try? s.check(e.key)) != nil) == e.good, "\(e.name)")
    }
}

@Test func rosters() throws {
    struct Example: Decodable { let name: String; let have: [Signed]; let next: Signed; let refused: String? }
    let all: [Example] = try examples("rosters.json")
    #expect(all.count == 32)
    for e in all {
        let good = (try? e.have.isEmpty ? Chain([e.next]) : {
            var c = try Chain(e.have)
            try c.append(e.next)
            return c
        }()) != nil
        #expect(good == (e.refused ?? "").isEmpty, "\(e.name)")
    }
}

@Test func policies() throws {
    struct Example: Decodable { let name: String, roster: Roster, have: [Signed]?, offered: [Signed]?, known: Bool?, refused: String? }
    let all: [Example] = try examples("policies.json")
    #expect(all.count == 46)
    for e in all {
        var c = try PolicyChain(e.have ?? [])
        let took = try? c.take(e.offered ?? [], e.roster)
        #expect(took == ((e.refused ?? "").isEmpty ? !(e.known ?? false) : nil), "\(e.name)")
        #expect(c.newest?.signed == (took == true ? e.offered : e.have)?.last, "\(e.name)")
        #expect(throws: Never.self, "\(e.name)") { try c.checkWhole() }
        for (i, v) in c.versions.enumerated() { // a later take must be able to walk it
            #expect(!v.prev.contains { p in c.versions[i...].contains { $0.hash == p } }, "\(e.name)")
        }
    }
}

@Test func policyText() throws {
    struct Example: Decodable { let name: String, old: [String: String]?, new: [String: String], renames: [Rename]?, hash: Hash, lines: [String]? }
    let all: [Example] = try examples("policytext.json")
    #expect(all.count > 10)
    for e in all {
        func files(_ f: [String: String]) -> PolicyFiles { f.mapValues { Data($0.utf8) } }
        let lines = PolicyText.lines(from: e.old.map(files), to: files(e.new), renames: e.renames ?? [])
        #expect(lines.map { Array($0.utf8) } == (e.lines ?? []).map { Array($0.utf8) }, "\(e.name)")
        #expect(SharedPolicy.hash(files(e.new)) == e.hash, "\(e.name)")
    }
}

@Test func pairing() throws {
    struct Example: Decodable {
        let code: String, host: String, key: GatewayKey, secret: Data, typed: String, offer: KeyOffer, welcome: Welcome
        let hash: Hash, digits: String, answer: GatewaySigned, read: PublicKey, call: GatewayClient.SignedCall, message: Data
    }
    let e: Example = try examples("pairing.json")
    let invite = try Invite(code: e.code)
    #expect(invite.host.description == e.host && invite.host.gateway == "laptop")
    #expect(invite.key == e.key && invite.secret == e.secret)
    #expect(try Invite.secret(typed: e.typed.lowercased().chunks(4).joined(separator: "-")) == e.secret)
    #expect(invite.fits(e.offer))
    #expect(!invite.fits(KeyOffer(key: e.key, check: Data(e.offer.check.reversed()))))
    #expect(invite.welcome(e.welcome.roster) == e.welcome)
    #expect(e.welcome.roster[1].hash == e.hash && e.hash.digits == e.digits)

    struct None: Decodable {}
    let answer = try JSONEncoder().encode(e.answer)
    let _: None? = try openAnswer(answer, from: e.key, nonce: e.hash.description)
    #expect(throws: Failure.self) { let _: None? = try openAnswer(answer, from: e.key, nonce: "old") }

    #expect(GatewayClient.SignedCall.message(e.call.payload) == e.message)
    #expect(e.read.checks(e.call.sig, of: e.message) && e.call.by == e.read.id)
}

extension String {
    func chunks(_ n: Int) -> [String] {
        stride(from: 0, to: count, by: n).map { String(dropFirst($0).prefix(n)) }
    }
}
