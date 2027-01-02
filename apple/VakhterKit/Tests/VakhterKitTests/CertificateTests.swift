import CryptoKit
import Foundation
import Synchronization
import Testing
@testable import VakhterKit

private struct Examples: Decodable {
    struct OneRoot: Decodable { let name: String, device: String, time: Int, serial: Data, tbs: Data, cert: Data, code: String }
    struct OneCA: Decodable { let name: String, root: Data, gateway: String, hosts: [String], time: Int, serial: Data, tbs: Data, cert: Data }
    let roots: [OneRoot]
    let cas: [OneCA]
    let key: GatewaySigned
    let gateway: Roster.Gateway
    let ca_key: PublicKey
    let signed_by: PublicKey

    static func read() throws -> Examples { try examples("certificates.json") }
}

/// Counts the questions for a finger.
private final class CountingKey: SigningKey {
    let inner = MemoryKey()
    let asked = Mutex(0)
    var publicKey: PublicKey { inner.publicKey }
    func sign(_ message: Data, reason: String) async throws -> Data { try await sign([message], reason: reason)[0] }
    func sign(_ messages: [Data], reason: String) async throws -> [Data] {
        asked.withLock { $0 += 1 }
        return try messages.map { try inner.key.signature(for: $0).derRepresentation }
    }
}

private func at(_ time: Int) -> Date { Date(timeIntervalSince1970: TimeInterval(time)) }

@Suite struct CertificateTests {
    @Test func theAppSignsTheBytesThatGoReads() throws {
        let all = try Examples.read()
        for e in all.roots {
            let text = CertificateText.root(all.signed_by, device: e.device, at: at(e.time), serial: e.serial)
            #expect(text.tbs == e.tbs, "\(e.name)")
            let root = try Root(e.cert, of: all.signed_by)
            #expect(root.code == e.code && root.subject == text.subject, "\(e.name)")
        }
        for e in all.cas {
            let root = try Root(e.root, of: all.signed_by)
            let text = CertificateText.ca(
                all.ca_key, gateway: e.gateway, hosts: e.hosts, under: (root.subject, root.key), at: at(e.time), serial: e.serial)
            #expect(text.tbs == e.tbs, "\(e.name)")
        }
    }

    @Test func aRootIsOnlyWhatThisKeySignedForItself() throws {
        let all = try Examples.read()
        #expect(throws: (any Error).self) { try Root(all.roots[0].cert, of: MemoryKey().publicKey) }
        #expect(throws: (any Error).self) { try Root(all.cas[0].cert, of: all.signed_by) }
        for n in 0..<all.roots[0].cert.count { // a gateway can send anything
            #expect(throws: (any Error).self) { try Root(all.roots[0].cert.prefix(n), of: all.signed_by) }
        }
        var other = all.roots[0].cert
        other[60] ^= 1
        #expect(Root.find([other, Data(), all.cas[0].cert, all.roots[0].cert], of: all.signed_by)?.der == all.roots[0].cert)
    }

    private func need(_ hosts: [String], _ all: Examples) throws -> CANeed {
        try JSONDecoder().decode(CANeed.self, from: JSONEncoder().encode(CANeed(gateway: all.gateway.name, key: all.key, hosts: hosts)))
    }

    private func roster(_ key: PublicKey, _ all: Examples, _ kind: Roster.ApproverKind = .phone) -> Roster {
        Roster(version: 1, approvers: [.init(name: "iPhone", kind: kind, approve: key, read: MemoryKey().publicKey)], gateways: [all.gateway])
    }

    @Test func aHostMustBeAWordOfThePolicy() throws {
        let all = try Examples.read(), key = MemoryKey().publicKey
        let texts: [PolicyFiles] = [["a.yaml": Data("hosts: [api.github.com, \"b.example.com\"]".utf8)], [:]]
        func change(_ hosts: String...) throws -> CAChange {
            try CAChange([need(hosts, all)], roots: [], texts: texts, roster: roster(key, all), key: key)
        }
        #expect(try change("api.github.com", "b.example.com").cas.first?.hosts.count == 2)
        for strange in ["github.com", "com", ".github.com", "pi.github.com", "evil.example.com", "hosts", ""] {
            #expect(throws: (any Error).self, "\(strange)") { try change("api.github.com", strange) }
        }
        do {
            _ = try change("api.github.com", "x” Run “evil” there. “")
            Issue.record("took a host that is not in the policy")
        } catch { #expect(error.localizedDescription.contains("a CA for “x Run evil there. ”, and")) }
    }

    @Test func onlyAKeyThatTheGatewaySaidGetsACA() throws {
        let all = try Examples.read(), key = MemoryKey().publicKey
        let texts: [PolicyFiles] = [["a.yaml": Data("api.github.com".utf8)]]
        let good = try need(["api.github.com"], all)
        #expect(try CAChange([good, good], roots: [], texts: texts, roster: roster(key, all), key: key).cas.map(\.key) == [all.ca_key])
        let forged = CANeed(gateway: "mini", key: GatewaySigned(payload: all.key.payload, sig: Data(all.key.sig.reversed())), hosts: good.hosts)
        let renamed = CANeed(gateway: "other", key: all.key, hosts: good.hosts)
        for bad in [forged, renamed] {
            #expect(throws: (any Error).self) { try CAChange([bad], roots: [], texts: texts, roster: roster(key, all), key: key) }
        }
        #expect(throws: (any Error).self) { try CAChange([good], roots: [], texts: texts, roster: roster(key, all, .mac), key: key) }
    }

    @Test func oneTouchSignsThePolicyTheRootAndTheCAs() async throws {
        let all = try Examples.read(), key = CountingKey()
        let texts: [PolicyFiles] = [["a.yaml": Data("api.github.com".utf8)]]
        let first = try CAChange([need(["api.github.com"], all)], roots: [], texts: texts, roster: roster(key.publicKey, all), key: key.publicKey)
        let policy = Data("the policy".utf8)
        let (more, bundle) = try await first.sign(with: [policy], key: key, reason: "")
        #expect(key.asked.withLock { $0 } == 1 && more.count == 1 && key.publicKey.checks(more[0], of: policy))
        let root = try #require(Root.find(bundle.roots, of: key.publicKey))
        #expect(verifies(bundle.cas[0], under: root.der))

        // The next CA is under the same root, so a Mac needs no new trust.
        let next = try CAChange([need(["api.github.com"], all)], roots: bundle.roots, texts: texts, roster: roster(key.publicKey, all), key: key.publicKey)
        let (_, later) = try await next.sign(key: key, reason: "")
        #expect(later.roots == bundle.roots && later.cas.count == 1)
        #expect(verifies(later.cas[0], under: root.der))
    }

    /// Asks the system, and not the code that made the certificates.
    private func verifies(_ ca: Data, under root: Data) -> Bool {
        guard let ca = SecCertificateCreateWithData(nil, ca as CFData), let root = SecCertificateCreateWithData(nil, root as CFData) else { return false }
        var trust: SecTrust?
        SecTrustCreateWithCertificates(ca, SecPolicyCreateBasicX509(), &trust)
        SecTrustSetAnchorCertificates(trust!, [root] as CFArray)
        return SecTrustEvaluateWithError(trust!, nil)
    }
}
