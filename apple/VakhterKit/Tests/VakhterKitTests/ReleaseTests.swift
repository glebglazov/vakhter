import Foundation
import Testing
@testable import VakhterKit

private struct Examples: Decodable {
    struct Content: Decodable { let name: String, content: ReleaseContent, hash: Hash, code: String }
    let contents: [Content]
}

@Suite struct ReleaseTests {
    let phone = Phone()

    @Test func goAndSwiftNameAContentTheSame() throws {
        let all = try examples("releases.json", as: Examples.self).contents
        #expect(all.count == 6)
        for e in all {
            #expect(e.content.hash == e.hash && e.content.code == e.code, "\(e.name)")
        }
    }

    @Test func readsTheChainsOfGo() throws {
        struct File: Decodable { struct One: Decodable { let name: String; let have: [Signed]? }; let chains: [One] }
        for e in try examples("releases.json", as: File.self).chains {
            #expect(throws: Never.self, "\(e.name)") { try ReleaseChain(e.have ?? []).checkWhole() }
        }
    }

    func offer(_ chain: [Signed] = [], stray: [Signed]? = nil, changes: [String] = ["One"], commit: String = String(repeating: "a", count: 40)) throws -> ReleaseOffer {
        let file = try JSONDecoder().decode(ReleaseContent.File.self, from: Data(#"{"hash":"\#(String(repeating: "b", count: 64))","size":5}"#.utf8))
        return ReleaseOffer(content: ReleaseContent(commit: commit, time: 1, changes: changes, files: ["linux/amd64": file]), chain: chain, stray: stray)
    }

    func signed(_ c: ReleaseChange) async throws -> Signed { try await .make(.release, c.body, key: phone.approve, reason: "") }

    @Test func eachReleaseComesAfterTheOneOfTheComputer() async throws {
        let first = try ReleaseChange(offer())
        #expect(first.body.number == 1 && first.body.prev == nil && first.before.isEmpty)
        let one = try await signed(first)
        let next = try ReleaseChange(offer([one], changes: ["Two"]))
        #expect(next.body.number == 2 && next.body.prev == [one.hash] && next.before == [one])

        // Two devices signed a second release at the same time.
        let a = try await signed(next), b = try await signed(ReleaseChange(offer([one], changes: ["Other"])))
        let repair = try ReleaseChange(offer([one, a], stray: [one, b]))
        #expect(repair.body.number == 3 && repair.body.prev == [a.hash, b.hash] && repair.before == [one, a, b])
        let three = try await signed(repair)
        #expect(throws: Never.self) { try ReleaseChain([one, a, b, three]).checkWhole() }
        #expect(try ReleaseChange(offer([one, a], stray: [one])).body.prev == [a.hash]) // it is only behind
        #expect(try ReleaseChange(offer([one, a], stray: [b])).body.prev == [a.hash]) // not whole, so it does not count
    }

    @Test func refusesWhatItCannotShow() throws {
        #expect(throws: Failure.self) { try ReleaseChange(offer(commit: "abc")) }
        #expect(try ReleaseChange(offer(changes: ["a\u{202E}b"])).changes == ["a\\u{202e}b"])
    }

    @Test func saysHowAReleaseEndedOnAComputer() throws {
        func state(_ json: String) throws -> ProgramState { try JSONDecoder().decode(ProgramState.self, from: Data(json.utf8)) }
        for (json, note) in [
            (#"{"commit":"abcdef0123"}"#, nil), (#"{"release":0,"upgrade":{}}"#, nil),
            (#"{"release":2}"#, "cannot install"), (#"{"release":2,"upgrade":{"release":1,"outcome":"installed"}}"#, "Release 2 waits"),
            (#"{"release":2,"upgrade":{"release":2,"outcome":"installed"}}"#, nil),
            (#"{"release":2,"upgrade":{"release":2,"outcome":"went-back","reason":"no answer"}}"#, "old version runs again. It says: “no answer”"),
            (#"{"release":2,"upgrade":{"release":2,"outcome":"refused","reason":"Run “evil”"}}"#, "not installed. It says: “Run evil”"),
        ] as [(String, String?)] {
            let got = try state(json).note
            #expect(note.map { got?.contains($0) ?? false } ?? (got == nil), "\(json): \(got ?? "nil")")
        }
        let old = try state(#"{"commit":"abcdef0123","time":1000,"modified":true}"#)
        #expect(old.title(newest: 1000).hasPrefix("Version abcdef0 of ") && old.title(newest: 1000).hasSuffix("in no commit"))
        #expect(old.title(newest: 2000).hasSuffix("not the newest"))
        #expect(try state("{}").title(newest: 0) == "Version unknown")
    }
}
