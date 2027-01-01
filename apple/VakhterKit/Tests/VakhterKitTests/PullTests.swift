import CryptoKit
import Foundation
import Testing
@testable import VakhterKit

/// A gateway that gives one answer after another, and keeps the body of each pull.
private actor OneGateway {
    let key = Curve25519.Signing.PrivateKey()
    private var answers: [String?] // nil: it refuses the call
    private var bodies: [[String: Any]] = []

    init(_ answers: [String?]) { self.answers = answers }

    func client() throws -> GatewayClient {
        let pub = try GatewayKey("ed25519:" + key.publicKey.rawRepresentation.base64EncodedString())
        return GatewayClient(host: try Host("laptop.example.ts.net:7843"), key: pub, read: MemoryKey()) { _, body in try await self.answer(body) }
    }

    /// The tag in each pull; nil: the pull does not have the field at all.
    func waits() -> [String?] { bodies.map { b in b.index(forKey: "waits").map { "\(b[$0].value)" } } }

    /// The tag of the CAs in each pull; nil: the pull does not have the field at all.
    func cas() -> [String?] { bodies.map { $0["cas"] as? String } }

    private func answer(_ data: Data) throws -> (Int, Data) {
        let call = try #require(try JSONSerialization.jsonObject(with: JSONDecoder().decode(GatewayClient.SignedCall.self, from: data).payload) as? [String: Any])
        bodies.append(try #require(call["body"] as? [String: Any]))
        guard let body = answers.removeFirst() else { return (502, Data()) }
        let nonce = try #require(call["nonce"] as? String)
        let payload = Data(#"{"kind":"vakhter/app-answer/1","nonce":"\#(nonce)","body":\#(body)}"#.utf8)
        return (200, try JSONEncoder().encode(GatewaySigned(payload: payload, sig: key.signature(for: payload))))
    }
}

private func request(_ rest: String = "") throws -> AppRequest {
    try JSONDecoder().decode(AppRequest.self, from: Data(#"{"nonce":"n","text":"words","expires":1000\#(rest)}"#.utf8))
}

@Suite struct PullTests {
    @Test func aRequestSaysIfACommandWaits() throws {
        let now = try #require(try request(#","wait":{"calls":2,"tried":900}"#).wait)
        #expect(now.words == "A command waits for you now." && now.lastTry == nil)
        let none = try #require(try request(#","wait":{"calls":0,"tried":900}"#).wait)
        #expect(none.words == "No command waits now. Your tap lets the next try in.")
        #expect(none.lastTry == Date(timeIntervalSince1970: 900))
        #expect(try request().wait == nil) // an old gateway
    }

    @Test func whoWaitsIsNotInWhatTheAppSigns() throws {
        let key = try gateway("laptop").key
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let with = try encoder.encode(Request(gateway: key, request(#","wait":{"calls":1,"tried":900}"#)))
        #expect(try with == encoder.encode(Request(gateway: key, request())))
    }

    @Test func aRequestLeavesTheListAtItsEnd() throws {
        let all = [try request()]
        #expect(all.waiting(at: Date(timeIntervalSince1970: 999)).count == 1)
        #expect(all.waiting(at: Date(timeIntervalSince1970: 1000)).isEmpty)
    }

    @Test func theTagGoesOnlyToAGatewayThatGaveOneAndAFailureDropsIt() async throws {
        let new = #"{"requests":[{"nonce":"n","text":"words","expires":1000,"wait":{"calls":1,"tried":900}}],"waits":"now"}"#
        let old = #"{"requests":[{"nonce":"n","text":"words","expires":1000}]}"#
        let g = OneGateway([new, old, new, nil, old, old])
        let client = try await g.client()
        var showing = Shown()
        for _ in 0..<6 {
            do { showing = Shown(try await client.pull(has: nil, showing: showing)) } catch { showing = Shown() }
        }
        #expect(await g.waits() == [nil, "now", nil, "now", nil, nil])
    }

    @Test func theTagOfTheCAsStaysUntilAFailure() async throws {
        let new = #"{"requests":[],"cas":{"tag":"t"}}"#, same = #"{"requests":[]}"#
        let g = OneGateway([new, same, same, nil, same, same])
        let client = try await g.client()
        var showing = Shown()
        for _ in 0..<6 {
            do { showing = Shown(try await client.pull(has: nil, showing: showing), after: showing) } catch { showing = Shown() }
        }
        #expect(await g.cas() == [nil, "t", "t", "t", nil, nil])
        #expect(showing.cas == nil) // the gateway has an old vakhter now
    }
}
