import CryptoKit
import Foundation
import Testing
@testable import VakhterKit

private struct Example: Decodable {
    let name: String, known: Bool, ask: Ask?
    enum CodingKeys: CodingKey { case name, known, ask }
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        (name, known) = (try c.decode(String.self, forKey: .name), try c.decode(Bool.self, forKey: .known))
        ask = Ask.known(in: c, .ask)
    }
}

@Test func asks() throws {
    let all: [Example] = try examples("asks.json")
    let raw: [[String: Any]] = try {
        let folder = URL(filePath: #filePath).appending(path: "../../../../../testdata/approval").standardized
        return try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: folder.appending(path: "asks.json"))) as? [[String: Any]])
    }()
    #expect(all.count == 5 && raw.count == 5)
    for (e, r) in zip(all, raw) {
        #expect((e.ask != nil) == e.known, "\(e.name)")
        guard let ask = e.ask else { continue }
        // The gateway compares each field that the app signs, also the empty ones.
        let signed = try JSONSerialization.jsonObject(with: JSONEncoder().encode(ask)) as? NSDictionary
        #expect(signed == r["ask"] as? NSDictionary, "\(e.name)")
    }
}

@Test func aRequestSignsTheAskOrTheText() throws {
    let all: [Example] = try examples("asks.json")
    let ask = String(decoding: try JSONEncoder().encode(all[0].ask), as: UTF8.self)
    let key = try GatewayKey("ed25519:" + Data(repeating: 1, count: 32).base64EncodedString())
    func request(_ ask: String) throws -> Request {
        let r = try JSONDecoder().decode(AppRequest.self, from: Data(#"{"nonce":"n","text":"words","expires":5,"ask":\#(ask)}"#.utf8))
        #expect(r.nonce == "n" && r.policy == nil)
        return Request(gateway: key, r)
    }
    let facts = try request(ask), words = try request(#"{"new":1}"#), none = try request("null")
    #expect(facts.ask == all[0].ask && facts.text == nil)
    #expect(words.ask == nil && words.text == "words" && none.text == "words")
    #expect(!String(decoding: try JSONEncoder().encode(facts), as: UTF8.self).contains("words"))
}

private func ask(_ change: [String: Any]) throws -> Ask {
    var all: [String: Any] = [
        "harness": "", "caller": "coding", "label": "", "session": "", "tool": "ssh", "secret": "server", "kind": "ssh", "title": "",
        "method": "ssh-login", "host": "server.example", "path": "", "rule": "", "command": "", "command_cut": 0, "command_seen": false,
        "folder": "", "reason": "", "scope": "command", "hold": 0,
    ]
    all.merge(change) { $1 }
    return try JSONDecoder().decode(Ask.self, from: JSONSerialization.data(withJSONObject: all))
}

@Test func theWordsOfACard() throws {
    let plain = try ask([:])
    #expect(plain.work == "coding" && plain.access == "SSH login to server.example" && plain.call == "ssh-login server.example")
    #expect(plain.gives == "This command may use ssh/server until it ends." && plain.approve == "Approve this command")
    #expect(try ask(["harness": "claude"]).work == "Claude Code")
    #expect(try ask(["label": "Login: Fix it", "title": "The server"]).work == "Login: Fix it")
    #expect(try ask(["title": "The server"]).access == "The server")
    #expect(try ask(["method": "sshsig", "host": "", "path": "git"]).access == "SSH signature for git")
    #expect(try ask(["tool": "aws", "kind": "aws", "method": "AssumeRole"]).access == "AWS keys: server")
    #expect(try ask(["tool": "github", "kind": "http", "method": "GET"]).access == "github: server")

    let reason = try ask(["scope": "reason", "hold": 1800, "session": "s", "rule": "GET /x"])
    #expect(reason.gives == "Each command of this session that gives this reason may use ssh/server for the calls of the rule “GET /x” for 30 minutes.")
    #expect(reason.approve == "Approve this reason for 30 minutes")
    #expect(try ask(["scope": "session"]).gives == "Each command of this token may use ssh/server until it ends.")
    #expect(Ask.words(3600) == "1 hour" && Ask.words(5400) == "1 hour 30 minutes")

    let script = try ask(["command": "sh -c 'a\n  b'"])
    #expect(script.commandLine == "sh -c 'a b'" && script.commandParts.program == "sh" && script.commandParts.rest == " -c 'a\n  b'")
    #expect(try ask(["command": "/opt/homebrew/bin/gh pr list"]).commandLine == "gh pr list")
}

@Test func theHistoryFindsTheWorkTheAccessAndTheCommand() throws {
    let a = try ask(["label": "Login: Fix it", "command": "gh pr list", "harness": "claude"])
    let p = Past(id: "x", kind: "request", text: "claude · Login: Fix it\nCommand: gh pr list", ask: a, asked: 1, ended: 2, outcome: "approved", by: "iphone")
    for s in ["", "login", "PR gh", "claude code", "ssh login", "iphone"] { #expect(p.fits(s), "\(s)") }
    for s in ["logout", "login zebra"] { #expect(!p.fits(s), "\(s)") }
}

@Test func anOpenAccessSaysHowLongItStaysOpen() throws {
    func access(_ scope: String, session: String = "", ends: Int64? = nil, uses: Int = 1) throws -> Access {
        let facts = try JSONEncoder().encode(ask(["scope": scope, "session": session]))
        var all: [String: Any] = ["id": "x", "text": "words", "ask": try JSONSerialization.jsonObject(with: facts), "since": 1000, "uses": uses]
        all["ends"] = ends
        return try JSONDecoder().decode(Access.self, from: JSONSerialization.data(withJSONObject: all))
    }
    let now = Date(timeIntervalSince1970: 1000)
    #expect(try access("session", ends: 1000 + 700).left(at: now) == "12 minutes left")
    #expect(try access("session", ends: 1000 + 3600).left(at: now) == "1 hour left")
    #expect(try access("session", ends: 1000 + 59).left(at: now) == "less than 1 minute left")
    #expect(try access("command").left(at: now) == "until the command ends")
    #expect(try access("reason", session: "s").left(at: now) == "until the session ends")
    #expect(try access("session").left(at: now) == "until its token ends")
    #expect(try [0, 1, 2].map { try access("command", uses: $0).calls } == ["no call yet", "1 call", "2 calls"])
}

private struct NoticeExample: Decodable { let key: Data, gateway: String, request: String, words: Data, ask: Ask }

@Test func theWordsOfANoticeOpenOnlyForTheirRequest() throws {
    let e: NoticeExample = try examples("notices.json")
    let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: e.key)
    let ask = try openWords(e.words, gateway: e.gateway, request: e.request, key: key)
    #expect(ask == e.ask)
    #expect(ask.notice(on: e.gateway) == "Claude Code asks for GitHub of the company on mac.")
    #expect(throws: (any Error).self) { try openWords(e.words, gateway: e.gateway, request: "n-2", key: key) }
    #expect(throws: (any Error).self) { try openWords(e.words, gateway: "server", request: e.request, key: key) }
    #expect(throws: (any Error).self) { try openWords(e.words, gateway: e.gateway, request: e.request, key: P256.KeyAgreement.PrivateKey()) }
    #expect(throws: (any Error).self) { try openWords(e.words.prefix(40), gateway: e.gateway, request: e.request, key: key) }
}
