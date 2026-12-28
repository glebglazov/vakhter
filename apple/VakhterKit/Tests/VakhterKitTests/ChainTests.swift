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

    @Test func aRenameKeepsTheDevice() async throws {
        var c = try await start()
        let r = try c.next(renaming: phone.approver("iPhone"), to: "iPhone 17")
        #expect(r.approvers == [phone.approver("iPhone 17"), pad.approver("iPad")])
        #expect(ChangeText.lines(from: c.roster, to: r) == ["“iPhone” is “iPhone 17” now. It is the same device."])
        #expect(throws: Failure.self) { try c.next(renaming: phone.approver("iPhone"), to: "iPad") }
        // A device may take the name of one that goes.
        let both = try c.next { $0.approvers = [pad.approver("iPhone")] }
        #expect(Set(ChangeText.lines(from: c.roster, to: both)) == [
            "Take “iPhone” off. It can approve nothing after this.", "“iPad” is “iPhone” now. It is the same device.",
        ])
        // The renamed device still signs.
        try c.append(try await phone.sign(r))
        try c.append(try await phone.sign(c.next(renaming: phone.approver("iPhone 17"), to: "iPhone")))
    }

    @Test func aRenameDoesNotBringBackWhatTheOtherSideTookOff() async throws {
        let base = try await start(), old = Phone()
        var a = base
        try a.append(try await phone.sign(a.next { $0.approvers.append(old.approver("old")) }))
        var b = a
        try a.append(try await phone.sign(a.next(renaming: old.approver("old"), to: "older")))
        try b.append(try await pad.sign(b.next { $0.approvers.removeLast() }))
        #expect(try a.repair(with: b).approvers.count == 2)
        #expect(try b.repair(with: a).approvers.count == 2)

        // A rename on one side only stays, from either side.
        var c = base, d = base
        try c.append(try await phone.sign(c.next(renaming: pad.approver("iPad"), to: "iPad Pro")))
        try d.append(try await pad.sign(d.next { $0.gateways.append(try! gateway("server")) }))
        #expect(try Set(c.repair(with: d).approvers.map(\.name)) == ["iPhone", "iPad Pro"])
        #expect(try Set(d.repair(with: c).approvers.map(\.name)) == ["iPhone", "iPad Pro"])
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
            "Add the computer “laptop”.", "Add “iPhone”, an iPhone or iPad. It can approve requests and the policy, and change this list.",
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
    @Test func aCodeSaysWhatItAdds() throws {
        let app = AppInvite(approve: phone.approve.publicKey, read: phone.read.publicKey), key = try gateway("laptop").key
        let mac = MacInvite(app: app, gateway: key)
        let back = ScanBack(host: try Host("laptop.example.ts.net"), key: key, roster: try Hash(String(repeating: "ab", count: 32)))
        let computer = "VAKHTER-GATEWAY/1 laptop.example.ts.net \(key) \(String(repeating: "A", count: 26))"
        #expect(try Code(app.code) == .device(app))
        #expect(try Code(mac.code) == .mac(mac))
        #expect(try Code(back.code) == .back(back))
        #expect(try Code(computer) == .computer(Invite(code: computer)))
        #expect(throws: Failure("This code is from a newer vakhter. Install this app again first.")) { try Code("VAKHTER-MAC/2 x") }
        #expect(throws: Failure("This is not a code of vakhter.")) { try Code("https://example.com") }
        #expect(throws: Failure.self) { try Code("VAKHTER-APP/1 x y") }
    }

    @Test func aMacTakesOnlyTheListOfThePhoneThatScannedItsCode() async throws {
        let mac = Phone(), base = try await start(), laptop = base.roster.gateways[0]
        let invite = MacInvite(app: AppInvite(approve: mac.approve.publicKey, read: mac.read.publicKey), gateway: laptop.key)
        #expect(try MacInvite(code: invite.code) == invite)
        func with(_ kind: Roster.ApproverKind) async throws -> Chain {
            var c = base
            try c.append(try await phone.sign(c.next {
                $0.approvers.append(.init(name: "laptop", kind: kind, approve: mac.approve.publicKey, read: mac.read.publicKey))
            }))
            return c
        }
        let chain = try await with(.mac), good = invite.welcome(chain)
        #expect(try invite.open(good) == chain)
        #expect(try invite.open(JSONDecoder().decode(MacWelcome.self, from: JSONEncoder().encode(good))) == chain)
        // Another secret, an older list, another kind, and a list with no such Mac.
        let other = MacInvite(app: invite.app, gateway: invite.gateway)
        #expect(throws: Failure.self) { try invite.open(other.welcome(chain)) }
        #expect(throws: Failure.self) { try invite.open(MacWelcome(app: good.app, roster: base.signed, check: good.check)) }
        #expect(throws: Failure.self) { try invite.open(invite.welcome(base)) }
        let phoneKind = try await with(.phone)
        #expect(throws: Failure.self) { try invite.open(invite.welcome(phoneKind)) }
    }

    @Test func aGatewayWithTheSameListNeedsNothing() async throws {
        var c = try await start()
        #expect(try c.meet(c.signed) == .send([]))
    }
}
