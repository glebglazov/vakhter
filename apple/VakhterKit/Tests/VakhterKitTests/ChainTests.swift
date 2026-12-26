import CryptoKit
import Foundation
import Testing
@testable import VakhterKit

/// A key in memory in place of one in the Secure Enclave.
struct MemoryKey: SigningKey {
    let key = P256.Signing.PrivateKey()
    var publicKey: PublicKey { try! PublicKey(point: key.publicKey.x963Representation) }
    func sign(_ message: Data, reason: String) async throws -> Data { try key.signature(for: message).derRepresentation }
}

struct Phone {
    let approve = MemoryKey(), read = MemoryKey()

    func approver(_ name: String) -> Roster.Approver {
        .init(name: name, kind: .phone, approve: approve.publicKey, read: read.publicKey)
    }

    func sign(_ r: Roster) async throws -> Signed { try await .make(.roster, r, key: approve, reason: "") }
}

func gateway(_ name: String) throws -> Roster.Gateway {
    .init(name: name, key: try GatewayKey("ed25519:" + Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString()))
}

@Suite struct ChainTests {
    let phone = Phone(), pad = Phone()

    /// An iPhone, an iPad and one computer, in two versions.
    func start() async throws -> Chain {
        var c = try Chain([try await phone.sign(Roster(version: 1, approvers: [phone.approver("iPhone")], gateways: [gateway("laptop")]))])
        try c.append(try await phone.sign(c.next { $0.approvers.append(pad.approver("iPad")) }))
        return c
    }

    @Test func aGatewayBehindGetsWhatItMisses() async throws {
        var c = try await start()
        #expect(try c.meet([c.signed[0]]) == .send([c.signed[1]]))
    }

    @Test func aNewerVersionOfAnotherPhoneIsTaken() async throws {
        var c = try await start(), other = c
        try other.append(try await pad.sign(other.next { $0.gateways.append(try! gateway("server")) }))
        #expect(try c.meet([other.signed[2]]) == .took)
        #expect(c == other)
    }

    @Test func aSplitIsRepairedOnBothSides() async throws {
        let base = try await start()
        let server = try gateway("server"), mini = try gateway("mini")
        var a = base, b = base
        try a.append(try await phone.sign(a.next { $0.gateways.append(server) }))
        try b.append(try await pad.sign(b.next { $0.gateways = [mini] }))
        #expect(try a.meet(b.signed) == .split(b))

        let repair = try a.repair(with: b)
        #expect(repair.gateways == [server, mini]) // the laptop was taken off on one side
        #expect(ChangeText.lines(from: b.roster, to: repair) == ["Add the computer “server”."])
        try a.append(try await phone.sign(repair))
        #expect(try a.meet(b.signed) == .send([a.newest.signed]))
        // The iPad pulls from a gateway that has the repair.
        #expect(try b.meet(a.signed) == .took)
        #expect(b.newest == a.newest)
    }

    @Test func theListOfAnotherOwnerIsNoSplit() async throws {
        var c = try await start()
        let other = try await ChainTests().start()
        #expect(throws: Failure.self) { try c.meet(other.signed) }
    }

    @Test func theLastPhoneStays() async throws {
        let c = try await start()
        #expect(throws: Failure.self) { try c.next { $0.approvers = [] } }
    }

    @Test func theTextNamesEachChange() async throws {
        let c = try await start()
        #expect(ChangeText.lines(from: nil, to: c.versions[0].roster) == [
            "Add the computer “laptop”.", "Add “iPhone”, an iPhone or iPad. It can approve requests and change this list.",
        ])
        let next = try c.next { $0.approvers.removeLast(); $0.gateways = [try! gateway("laptop")] }
        #expect(ChangeText.lines(from: c.roster, to: next) == [
            "The computer “laptop” gets another key.", "Take “iPad” off. It can approve nothing after this.",
        ])
    }

    @Test func codesGiveBackWhatTheyHold() throws {
        let app = AppInvite(approve: phone.approve.publicKey, read: phone.read.publicKey)
        #expect(try AppInvite(code: app.code) == app)
        let back = ScanBack(host: try Host("laptop.example.ts.net"), key: try gateway("laptop").key, roster: Hash(of: Data()))
        #expect(try ScanBack(code: back.code) == back)
        #expect(try back.host.neighbour("server").description == "server.example.ts.net:7843")
        for bad in ["", "laptop/x", "a b", "laptop.example.ts.net:7843/..", "https://laptop", ".ts.net", "user@laptop"] {
            #expect(throws: Failure.self) { try Host(bad) }
        }
    }
}

extension ChainTests {
    @Test func aGatewayWithTheSameListNeedsNothing() async throws {
        var c = try await start()
        #expect(try c.meet(c.signed) == .send([]))
    }
}
