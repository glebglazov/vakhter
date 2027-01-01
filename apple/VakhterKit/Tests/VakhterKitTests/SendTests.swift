import Foundation
import Testing
@testable import VakhterKit

private struct Example: Decodable {
    let name: String, now: Int64, send: Send, good: Bool
    var when: Date { Date(timeIntervalSince1970: TimeInterval(now)) }
}

private func roster(_ names: [String: GatewayKey]) -> Roster {
    Roster(version: 1, approvers: [], gateways: names.sorted { $0.key < $1.key }.map { .init(name: $0.key, key: $0.value) })
}

/// Go reads the same file, so the app and a gateway refuse the same sends.
@Test func sends() throws {
    let all: [Example] = try examples("sends.json")
    #expect(all.count == 12)
    for e in all { #expect(((try? e.send.check(e.when)) != nil) == e.good, "\(e.name)") }
}

@Test func aSendShowsTheNamesOfTheListOfTheApp() throws {
    let e = try #require(try examples("sends.json", as: [Example].self).first)
    let (a, b) = (e.send.to[0].gateway, e.send.to[1].gateway)
    let c = try SendChange(e.send, roster: roster(["server": a, "laptop": b]), now: e.when)
    #expect(c.names == "server and laptop")
    #expect(c.receivers[0].secrets == e.send.to[0].secrets)
    #expect(throws: Failure("The secrets go to a computer that is not on your list.")) {
        try SendChange(e.send, roster: roster(["server": a]), now: e.when)
    }
}

@Test func anAppRequestHasItsSend() throws {
    let e = try #require(try examples("sends.json", as: [Example].self).first)
    let send = String(decoding: try JSONEncoder().encode(e.send), as: UTF8.self)
    let r = try JSONDecoder().decode(AppRequest.self, from: Data(#"{"nonce":"n","text":"words","expires":5,"send":\#(send)}"#.utf8))
    #expect(r.send == e.send)
}
