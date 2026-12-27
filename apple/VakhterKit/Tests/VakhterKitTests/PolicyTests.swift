import Foundation
import Testing
@testable import VakhterKit

/// The changes of an iPhone and a Mac, as gateways take them.
@Suite struct PolicyTests {
    let phone = Phone(), mac = Phone(), gone = Phone()

    func roster(policy: Hash? = nil) throws -> Roster {
        Roster(version: 1, policy: policy, approvers: [phone.approver("iPhone"), mac.approver("Mac")], gateways: [try gateway("laptop")])
    }

    func files(_ text: String) -> PolicyFiles { ["policy.yaml": Data(text.utf8)] }

    /// What a gateway that has `have` runs after an app signed `c`.
    func take(_ c: PolicyChange, by who: Phone, on have: SharedPolicy? = nil, _ r: Roster) async throws -> SharedPolicy {
        var chain = have?.chain ?? PolicyChain()
        let signed = try await Signed.make(.policy, c.body, key: who.approve, reason: "")
        #expect(try chain.take(c.before + [signed], r))
        return try #require(try SharedPolicy(chain, c.files))
    }

    @Test func theFirstVersionShowsAllFiles() async throws {
        let c = try PolicyChange(files("a: 1\n"), after: nil, runs: 7, renames: [])
        #expect(c.body.version == 8 && c.body.prev == nil && c.since == nil)
        #expect(c.lines == ["--- /dev/null", "+++ b/policy.yaml", "@@ -0,0 +1,1 @@", "+a: 1"])
        let one = try await take(c, by: mac, roster())
        let next = try PolicyChange(files("a: 2\n"), after: one, runs: 8, renames: [])
        #expect(next.body.version == 9 && next.body.prev == [one.newest.hash] && next.since == 8)
        #expect(next.lines.suffix(2) == ["-a: 1", "+a: 2"])
        #expect(try await take(next, by: phone, on: one, roster()).chain.versions.count == 2)
    }

    @Test func oneApprovalRepairsASplitOnBothSides() async throws {
        let r = try roster()
        let base = try await take(PolicyChange(files("a: 1\n"), after: nil, runs: 0, renames: []), by: phone, r)
        let a = try await take(PolicyChange(files("a: 2\n"), after: base, runs: 0, renames: []), by: phone, on: base, r)
        let b = try await take(PolicyChange(files("a: 3\n"), after: base, runs: 0, renames: []), by: mac, on: base, r)
        var chain = a.chain
        #expect(throws: Failure.self) { try chain.take(b.chain.signed, r) }

        let repair = try PolicyChange(repairing: b, with: a, renames: [])
        #expect(repair.lines.suffix(2) == ["-a: 3", "+a: 2"]) // what changes where b runs
        #expect(repair.body.version == 3)
        for side in [a, b, base] { #expect(try await take(repair, by: phone, on: side, r).files == a.files) }

        let change = try PolicyChange(files("a: 4\n"), after: a, and: b, runs: 0, renames: [])
        #expect(change.lines.suffix(2) == ["-a: 2", "+a: 4"])
        for side in [a, b] { #expect(try await take(change, by: phone, on: side, r).newest.number == 3) }
    }

    /// A computer that was taken over sends what it likes. Nothing of it may stop
    /// the next versions.
    @Test func aComputerCannotUseUpTheNumbers() async throws {
        let r = try roster(), f = files("a: 1\n")
        let first = try PolicyChange(f, after: nil, runs: .max, renames: [])
        #expect(first.body.version == 1)
        let one = try await take(first, by: phone, r)

        func signed(_ version: UInt64, _ prev: [Hash]?) async throws -> Signed {
            try await Signed.make(.policy, PolicyBody(version: version, prev: prev, files: SharedPolicy.hash(f)), key: gone.approve, reason: "")
        }
        await #expect(throws: Failure.self) { try PolicyChain([try await signed(1 << 62, nil)]) }
        let jump = try await signed(1 << 62, [one.newest.hash])
        #expect(throws: Failure.self) { try PolicyChain(one.chain.signed + [jump]).checkWhole() }
        #expect(throws: Failure.self) { try PolicyChain([jump]).checkWhole() }
        try one.chain.checkWhole()

        let theirs = try await PolicyChain([signed(5, nil)])
        #expect(!theirs.newest!.isSigned(by: phone.approver("iPhone")) && one.newest.isSigned(by: phone.approver("iPhone")))
    }

    /// After `pair --replace`, the policy is from an app that is on no roster.
    @Test func aNewAppTakesThePolicyOver() async throws {
        var old = try roster()
        old.approvers.append(gone.approver("old"))
        let runs = try await take(PolicyChange(files("a: 1\n"), after: nil, runs: 0, renames: []), by: gone, old)
        let now = try roster()
        var mine = PolicyChain()
        #expect(throws: Failure.self) { try mine.take(runs.chain.signed, now) }

        let c = try PolicyChange(repairing: runs, with: nil, renames: [])
        #expect(c.since == nil && c.lines.last == "+a: 1" && c.files == runs.files)
        let after = try await take(c, by: phone, on: runs, now)
        #expect(try mine.take(after.chain.signed, now))
    }

    @Test func aRosterNamesTheNewestPolicyAndNeverAnOlderOne() async throws {
        let r = try roster()
        let one = try await take(PolicyChange(files("a: 1\n"), after: nil, runs: 0, renames: []), by: phone, r)
        let two = try await take(PolicyChange(files("a: 2\n"), after: one, runs: 0, renames: []), by: phone, on: one, r)
        var list = try Chain([try await phone.sign(r)])
        let laptop = r.gateways[0]
        let named = try list.next(knowing: two.chain) { $0.gateways = [.init(name: "macbook", key: laptop.key)] }
        #expect(named.policy == two.newest.hash)
        #expect(ChangeText.lines(from: r, to: named) == ["The computer “laptop” is “macbook” now, with the same key."])
        try list.append(try await phone.sign(named))
        #expect(Rename.all(in: list) == [Rename(from: "laptop", to: "macbook")])
        #expect(try list.next(knowing: one.chain) { _ in }.policy == two.newest.hash)
        #expect(try list.next { _ in }.policy == two.newest.hash)
    }

    @Test func otherFilesThanTheSignedOnesAreRefused() async throws {
        let one = try await take(PolicyChange(files("a: 1\n"), after: nil, runs: 0, renames: []), by: phone, roster())
        #expect(throws: Failure.self) { try SharedPolicy(one.chain, files("a: 2\n")) }
        #expect(throws: Failure.self) { try PolicyChange(["pölicy": Data()], after: nil, runs: 0, renames: []) }
        #expect(throws: Failure.self) { try PolicyChange(["a": Data([0xFF])], after: nil, runs: 0, renames: []) }
    }
}
