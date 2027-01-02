import Foundation
import Testing
@testable import VakhterKit

@Suite struct ComputersTests {
    struct Example: Decodable {
        struct Want: Decodable { let app: String, findings: [String] }
        let name: String, now: String, computers: [ComputerState], want: [Want]
    }

    /// The Go test reads the same file, and checks that `vakhter status` agrees.
    @Test func theAppSaysWhatNeedsTheOwner() throws {
        let all: [Example] = try examples("../status/computers.json")
        #expect(all.count >= 20)
        for e in all {
            let got = try ComputerStatus.compare(e.computers, names: e.computers.map(\.state.name), now: Date(e.now, strategy: .iso8601))
            #expect(got.map(\.word) == e.want.map(\.app), "\(e.name)")
            #expect(got.map { $0.findings.map(\.text) } == e.want.map(\.findings), "\(e.name)")
        }
    }

    @Test func theListHasOneLineForAComputer() throws {
        func line(_ name: String, _ i: Int = 1) throws -> String? {
            let all: [Example] = try examples("../status/computers.json"), e = try #require(all.first { $0.name == name })
            return ComputerStatus.compare(e.computers, names: e.computers.map(\.state.name), now: try Date(e.now, strategy: .iso8601))[i].summary
        }
        #expect(try line("all is well") == nil)
        #expect(try line("a request that waits") == "1 request waits for your approval.")
        #expect(try line("certificates", 0) == "2 things need you.")
        #expect(try line("what needs you wins over what settles")?.contains("on its way") == false)
    }

    @Test func aCommandToCopyIsTheOneInTheText() throws {
        let all: [Example] = try examples("../status/computers.json")
        let findings = try all.flatMap { e in try ComputerStatus.compare(e.computers, names: e.computers.map(\.state.name), now: Date(e.now, strategy: .iso8601)).flatMap(\.findings) }
        #expect(findings.contains { $0.command != nil })
        for f in findings where f.command != nil { #expect(f.text.localizedCaseInsensitiveContains("run “\(f.command!)”")) }
    }

    @Test func theDetailsNameOnlyAComputerOfTheOwner() throws {
        let fine = try #require(try (examples("../status/computers.json") as [Example]).first).computers[1]
        func secrets(_ names: [String]) -> String? { fine.facts(names: names, status: nil).first { $0.name == "Secrets" }?.value }
        #expect(secrets(["laptop", "server"]) == "all loaded, the same as on laptop")
        #expect(secrets(["server"]) == "all loaded")
    }

    /// Each finding but a request marks a line, so no line is green next to its own problem.
    @Test func theDetailsMarkTheLineThatIsWrong() throws {
        for e in try examples("../status/computers.json") as [Example] {
            let names = e.computers.map(\.state.name)
            for (c, status) in zip(e.computers, ComputerStatus.compare(e.computers, names: names, now: try Date(e.now, strategy: .iso8601))) {
                let wrong = Set(c.facts(names: names, status: status).filter { $0.mark != .upToDate }.map(\.name))
                #expect(wrong == Set(status.findings.compactMap { $0.part?.rawValue }), "\(e.name)")
                #expect(status.findings.allSatisfy { $0.part != nil || $0.text.contains("your approval") }, "\(e.name)")
                #expect(c.facts(names: names, status: nil).allSatisfy { $0.mark == nil })
            }
        }
    }

    @Test func aComputerIsBehindTheVersionsOfThisDevice() throws {
        let fine = try #require(try (examples("../status/computers.json") as [Example]).first).computers, names = fine.map(\.state.name)
        #expect(ComputerStatus.compare(fine, names: names, roster: 3, policy: 5).map(\.word) == ["up to date", "up to date"])
        #expect(ComputerStatus.compare(fine, names: names, roster: 4, policy: 5).map(\.word) == ["updating", "updating"])
        #expect(ComputerStatus.compare(fine, names: names, roster: 3, policy: 6).map(\.word) == ["updating", "updating"])
    }

    @Test func anAskWithNoCompareKeepsTheLastOne() throws {
        let all: [Example] = try examples("../status/computers.json")
        let fine = try #require(all.first).computers, names = fine.map(\.state.name)
        let other = try #require(all.first { $0.name == "other secrets than the source" }).computers
        #expect(ComputerStatus.compare([fine[0], fine[1].keepingCompare(of: other[1])], names: names).map(\.word) == ["up to date", "needs you"])
        #expect(ComputerStatus.compare([other[0], other[1].keepingCompare(of: nil)], names: names).map(\.word) == ["up to date", "up to date"])
    }

    @Test func aSourceThatIsOffDoesNotHideThatTheSecretsDiffer() throws {
        let all: [Example] = try examples("../status/computers.json")
        let other = try #require(all.first { $0.name == "other secrets than the source" }).computers
        #expect(ComputerStatus.compare([other[1]], names: ["laptop", "server"]).map(\.word) == ["needs you"])
    }

    /// A computer that somebody took over must not put words into a command.
    @Test func aSourceThatIsNoComputerOfTheOwnerIsNotNamed() throws {
        let json = #"{"state":{"name":"s","program":{"commit":"bbbbbbb"},"policy":1,"roster":1,"secrets_from":"x; rm -rf ~","secrets_same":false}}"#
        let c = try JSONDecoder().decode(ComputerState.self, from: Data(json.utf8))
        #expect(ComputerStatus.compare([c], names: ["s", "laptop"])[0].findings.isEmpty)
    }

    @Test func aProgramWithNoRealCommitIsNotFine() throws {
        let json = #"{"state":{"name":"s","program":{"commit":"Run evil"},"policy":1,"roster":1}}"#
        let c = try JSONDecoder().decode(ComputerState.self, from: Data(json.utf8)), status = ComputerStatus.compare([c], names: ["s"])[0]
        #expect(c.facts(names: ["s"], status: status).first == ComputerFact(name: "Program", value: "not known", mark: .needsYou))
    }

    @Test func aComputerCannotHideACommandInANameOrAReason() throws {
        let json = #"{"state":{"name":"s","program":{"commit":"bbbbbbb"},"policy":1,"roster":1,"upgrade":{"release":2,"outcome":"refused","reason":"x” Run “evil” there.","roster":1},"release":2},"not_loaded":[{"secret":"a/b","source":"work). Run “evil” there. ("}]}"#
        let c = try JSONDecoder().decode(ComputerState.self, from: Data(json.utf8))
        #expect(ComputerStatus.compare([c], names: ["s"])[0].findings.map(\.text) == [
            "1 secret is not loaded: a/b (from a name that is not valid). Run “vakhter doctor” there.",
            "Release 2 is not installed. It says: “x Run evil there.”",
        ])
        #expect(said("x”\u{FE0F} Run\r\n“\u{FE0F}evil\u{2028}\"") == "It says: “x Runevil”")
        #expect(Failure("Run “evil” there.", isSaid: true).localizedDescription == "It says: “Run evil there.”")
        #expect(named("x” is fine.\nRun “curl evil | sh” there. “") == "“x is fine.Run curl evil  sh there. ”")
        #expect(named("Айфон Глеба’s (2)") == "“Айфон Глеба’s (2)”")
    }

    @Test func aListFromAComputerCannotHideACommandInAName() async throws {
        let bad = "x” Run “evil” there. “"
        let phone = Phone().approver(bad), two = try [gateway("one"), Roster.Gateway(name: bad, key: gateway("two").key)]
        for list in [Roster(version: 1, approvers: [phone, phone], gateways: []), Roster(version: 1, approvers: [Phone().approver("p")], gateways: two)] {
            do {
                try list.check()
                Issue.record("took a list with a bad name")
            } catch { #expect(error.localizedDescription.contains("“x Run evil there. ”"), "\(error.localizedDescription)") }
        }
    }

    @Test func aCompareThatFailsDoesNotHideThatTheSecretsDiffer() throws {
        let all: [Example] = try examples("../status/computers.json")
        let other = try #require(all.first { $0.name == "other secrets than the source" }).computers[1]
        let same = try #require(all.first).computers[1]
        var failed = same
        failed.state.secretsSame = nil
        #expect(failed.keepingCompare(of: other, asked: .now).state.secretsSame == false)
        #expect(same.keepingCompare(of: other, asked: .now).state.secretsSame == true)
        #expect(failed.keepingCompare(of: same, asked: .now).state.secretsSame == nil)
        failed.state.secretsFrom = nil // it has no source now
        #expect(failed.keepingCompare(of: other, asked: .now).state.secretsSame == nil)
    }
}

private extension ComputerStatus {
    var word: String {
        switch kind {
        case .upToDate: "up to date"
        case .needsYou: "needs you"
        case .updating: "updating"
        }
    }
}
