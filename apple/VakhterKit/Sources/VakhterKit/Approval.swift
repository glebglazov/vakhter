import CryptoKit
import Foundation

/// A failure in words for the owner.
public struct Failure: LocalizedError, Equatable {
    public let text: String
    /// The text came from a computer, and not from this app.
    let isSaid: Bool

    public init(_ text: String) { self.init(text, isSaid: false) }
    init(_ text: String, isSaid: Bool) { (self.text, self.isSaid) = (text, isSaid) }
    /// What the owner reads. The words of a computer are in quotes, so they cannot look like the words of the app.
    public var errorDescription: String? { isSaid ? said(text) : text }
}

/// A SHA-256, written as 64 hex digits. It names a version of the roster, or a key.
public struct Hash: Hashable, Sendable, Codable, CustomStringConvertible {
    public let bytes: Data

    init(of message: Data) { bytes = Data(SHA256.hash(data: message)) }

    public init(_ text: String) throws {
        let digits = Array(text.utf8)
        let values = digits.compactMap { Character(UnicodeScalar($0)).hexDigitValue }
        guard digits.count == 64, values.count == 64 else { throw Failure("A fingerprint is 64 hex digits.") }
        bytes = Data(stride(from: 0, to: 64, by: 2).map { UInt8(values[$0] * 16 + values[$0 + 1]) })
    }

    public init(from decoder: any Decoder) throws { try self.init(String(from: decoder)) }
    public func encode(to encoder: any Encoder) throws { try description.encode(to: encoder) }
    public var description: String { bytes.map { String(format: "%02x", $0) }.joined() }

    /// The 6 digits that the owner reads here and types at the gateway.
    public var digits: String {
        String(format: "%06d", Int(bytes.prefix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) } % 1_000_000))
    }
}

/// The public half of a key that an app made in the Secure Enclave.
public struct PublicKey: Hashable, Sendable, Codable, CustomStringConvertible {
    /// The uncompressed point, 65 bytes.
    let point: Data

    public init(point: Data) throws {
        _ = try P256.Signing.PublicKey(x963Representation: point) // refuses a point that is not on the curve
        self.point = point
    }

    public init(_ text: String) throws {
        guard text.hasPrefix("p256:"), let raw = Data(base64Encoded: String(text.dropFirst(5))),
              let key = try? PublicKey(point: raw) else { throw Failure("This is not the key of an app.") }
        self = key
    }

    public init(from decoder: any Decoder) throws { try self.init(String(from: decoder)) }
    public func encode(to encoder: any Encoder) throws { try description.encode(to: encoder) }
    public var description: String { "p256:" + point.base64EncodedString() }

    /// The name of the key in a signature.
    public var id: Hash { Hash(of: point) }

    func checks(_ signature: Data, of message: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: point),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.isValidSignature(signature, for: message)
    }
}

/// The public key of a gateway.
public struct GatewayKey: Hashable, Sendable, Codable, CustomStringConvertible {
    let raw: Data

    public init(_ text: String) throws {
        guard text.hasPrefix("ed25519:"), let raw = Data(base64Encoded: String(text.dropFirst(8))), raw.count == 32
        else { throw Failure("This is not the key of a gateway.") }
        self.raw = raw
    }

    public init(from decoder: any Decoder) throws { try self.init(String(from: decoder)) }
    public func encode(to encoder: any Encoder) throws { try description.encode(to: encoder) }
    public var description: String { "ed25519:" + raw.base64EncodedString() }

    func open(_ signed: GatewaySigned) throws -> Data {
        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: raw),
              key.isValidSignature(signed.sig, for: signed.payload)
        else { throw Failure("The answer is not from the key of this computer.") }
        return signed.payload
    }
}

/// What a gateway signed with its gateway key.
struct GatewaySigned: Codable, Hashable {
    let payload: Data
    let sig: Data
}

public enum Kind: String, Codable, Sendable { case roster, policy, request, release, send }

/// One approval of one approver. The signature covers `kind` and `body` as they
/// are, so Go and Swift never need to write the same JSON.
public struct Signed: Codable, Hashable, Sendable {
    public let kind: Kind
    public let body: Data
    public let by: Hash
    public let sig: Data

    var message: Data { Data("vakhter approval 1\n\(kind.rawValue)\n".utf8) + body }

    /// Names what was approved. The signature is not part of it.
    public var hash: Hash { Hash(of: message) }

    func check(_ key: PublicKey) throws {
        guard by == key.id, key.checks(sig, of: message) else {
            throw Failure("The signature is not from this approve key.")
        }
    }

    /// Signs with the approve key, which asks for a face or a finger each time.
    public static func make(_ kind: Kind, _ body: some Encodable, key: any SigningKey, reason: String) async throws -> Signed {
        let draft = try draft(kind, body, key: key)
        return draft.with(try await key.sign(draft.message, reason: reason))
    }

    /// Has no signature yet, for a touch that signs more than this.
    static func draft(_ kind: Kind, _ body: some Encodable, key: any SigningKey) throws -> Signed {
        Signed(kind: kind, body: try JSONEncoder().encode(body), by: key.publicKey.id, sig: Data())
    }

    func with(_ sig: Data) -> Signed { Signed(kind: kind, body: body, by: by, sig: sig) }
}

/// One operation on one gateway: the body of a request approval. It has what the
/// app showed: the ask, or the text of the gateway.
public struct Request: Codable, Equatable, Sendable {
    public let gateway: GatewayKey
    public let nonce: String
    public let text: String?
    public let ask: Ask?

    public init(gateway: GatewayKey, _ r: AppRequest) {
        (self.gateway, nonce, ask) = (gateway, r.nonce, r.ask)
        text = r.ask == nil ? r.text : nil
    }

    init(gateway: GatewayKey, nonce: String, text: String) {
        (self.gateway, self.nonce, self.text, ask) = (gateway, nonce, text, nil)
    }
}

/// Counts the fields of all objects in valid JSON: the colons outside of strings.
private func fields(_ json: Data) -> Int {
    var n = 0, text = false, escaped = false
    for c in json {
        if escaped { escaped = false; continue }
        switch c {
        case UInt8(ascii: "\\"): escaped = text
        case UInt8(ascii: "\""): text.toggle()
        case UInt8(ascii: ":") where !text: n += 1
        default: break
        }
    }
    return n
}

/// Reads signed JSON and refuses each part that `T` does not know: a person must
/// not approve on top of something that the app cannot show.
func decodeStrictly<T: Codable>(_ type: T.Type, _ data: Data) throws -> T {
    let value = try JSONDecoder().decode(type, from: data)
    let known = try JSONSerialization.jsonObject(with: JSONEncoder().encode(value))
    guard let read = try JSONSerialization.jsonObject(with: data) as? NSObject, read.isEqual(known),
          fields(data) == fields(try JSONEncoder().encode(value)) else { // a field twice reads in two ways
        throw Failure("This message has a part that this version of the app does not know.")
    }
    return value
}
