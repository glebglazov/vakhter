#if SANDBOX
import CryptoKit
import Foundation
import VakhterKit

// What the app of `make sandbox` has in place of the real things. Only that
// build has this file: it asks for no finger, so it must never be on a roster.

enum Sandbox {
    static let folder = ProcessInfo.processInfo.environment["VAKHTER_SANDBOX"] ?? "/nonexistent"
    static let socket = ControlSocket(path: folder + "/gateways/one/Library/Application Support/vakhter/run/vakhter.sock")
    private static let session = URLSession(configuration: .ephemeral, delegate: Trust(), delegateQueue: nil)

    static let transport: Transport = { url, body in
        var r = URLRequest(url: url, timeoutInterval: 40)
        r.httpMethod = "POST"
        r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        r.httpBody = body
        let (data, response) = try await session.data(for: r)
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
    }

    /// Trusts the CA of the sandbox, and nothing else.
    private final class Trust: NSObject, URLSessionDelegate {
        func urlSession(_: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
            guard let trust = challenge.protectionSpace.serverTrust,
                  let pem = try? String(contentsOfFile: Sandbox.folder + "/ca.pem", encoding: .utf8),
                  let der = Data(base64Encoded: pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()),
                  let ca = SecCertificateCreateWithData(nil, der as CFData),
                  SecTrustSetAnchorCertificates(trust, [ca] as CFArray) == errSecSuccess, SecTrustEvaluateWithError(trust, nil)
            else { return (.cancelAuthenticationChallenge, nil) }
            return (.useCredential, URLCredential(trust: trust))
        }
    }
}

struct SandboxKey: SigningKey {
    private let key = P256.Signing.PrivateKey()
    let publicKey: PublicKey

    init() throws { publicKey = try PublicKey(point: key.publicKey.x963Representation) }
    func sign(_ message: Data, reason: String) async throws -> Data { try key.signature(for: message).derRepresentation }
}

/// The keys end with the app, so its list does too.
enum BookStore {
    static func read() throws -> Data? { nil }
    static func write(_: Data) throws {}
    static func delete() {}
}
#endif
