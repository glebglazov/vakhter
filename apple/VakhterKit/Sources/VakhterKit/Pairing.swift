import CryptoKit
import Foundation

/// The address of the approval page of a gateway: a Tailscale name and a port.
public struct Host: Hashable, Sendable, Codable, CustomStringConvertible {
    public let description: String
    static let port = 7843

    public init(_ text: String) throws {
        let t = text.lowercased()
        guard let m = t.wholeMatch(of: /([a-z0-9][a-z0-9.\-]*)(:[0-9]{1,5})?/), !m.1.hasSuffix("."), Roster.isGatewayName(Self.label(t))
        else { throw Failure("\(named(text)) is not the address of a computer.") }
        description = m.2 == nil ? "\(t):\(Self.port)" : t
    }

    public init(from decoder: any Decoder) throws { try self.init(String(from: decoder)) }
    public func encode(to encoder: any Encoder) throws { try description.encode(to: encoder) }

    /// The name of the gateway on the roster: the first part of its address.
    public var gateway: String { Self.label(description) }

    /// The address of another gateway of the same owner: same tailnet, same port.
    public func neighbour(_ gateway: String) throws -> Host {
        try Host(gateway + description.dropFirst(self.gateway.count))
    }

    var url: URL { URL(string: "https://\(description)")! }

    private static func label(_ s: String) -> String { String(s.prefix { $0 != "." && $0 != ":" }) }
}

/// The QR code that `sudo vakhter setup` shows.
public struct Invite: Equatable, Sendable {
    public let host: Host
    public let key: GatewayKey
    let secret: Data

    init(host: Host, key: GatewayKey, secret: Data) { (self.host, self.key, self.secret) = (host, key, secret) }

    public init(code: String) throws {
        let parts = code.split(separator: " ").map(String.init)
        guard parts.count == 4, parts[0] == "VAKHTER-GATEWAY/1"
        else { throw Failure("This is not a code of “sudo vakhter setup”.") }
        self.init(host: try Host(parts[1]), key: try GatewayKey(parts[2]), secret: try Self.secret(typed: parts[3]))
    }

    /// Reads the 26 letters and digits of base32, as a person types them.
    static func secret(typed: String) throws -> Data {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let letters = typed.uppercased().filter { !$0.isWhitespace && $0 != "-" }
        let values = letters.compactMap { alphabet.firstIndex(of: $0) }
        guard letters.count == 26, values.count == 26, values[25] & 3 == 0
        else { throw Failure("The code has 26 letters and digits. Look at it again: it has no 0, 1, 8 or 9.") }
        var out = Data(), bits = 0, count = 0
        for v in values {
            (bits, count) = (bits << 5 | v, count + 5)
            if count >= 8 {
                count -= 8
                out.append(UInt8(bits >> count & 0xff))
            }
            bits &= 0xff
        }
        return out
    }

    private func mac(_ message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: secret)))
    }

    /// Says whether the gateway that offers the key has the secret too.
    func fits(_ offer: KeyOffer) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(
            offer.check, authenticating: Data("vakhter invite 1\n\(host)\n\(offer.key)\n".utf8), using: SymmetricKey(data: secret))
    }

    /// The answer to the invite. Its check says that the sender saw the code.
    func welcome(_ versions: [Signed]) -> Welcome {
        Welcome(roster: versions, check: mac(versions.reduce(Data("vakhter welcome 1\n\(key)\n".utf8)) { $0 + $1.hash.bytes }))
    }
}

struct KeyOffer: Codable {
    let key: GatewayKey
    let check: Data
}

struct Welcome: Codable, Equatable {
    let roster: [Signed]
    let check: Data
}

/// The code in the window of a new Mac app. Its secret is for one use: only a
/// phone that sees this window can make the welcome that the app takes.
public struct MacInvite: Equatable, Sendable {
    public let app: AppInvite
    /// The gateway of the same Mac. It brings the welcome to the app.
    public let gateway: GatewayKey
    let secret: Data

    public init(app: AppInvite, gateway: GatewayKey) {
        (self.app, self.gateway) = (app, gateway)
        secret = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
    }

    public init(code: String) throws {
        let parts = code.split(separator: " ").map(String.init)
        guard parts.count == 5, parts[0] == "VAKHTER-MAC/1", let secret = Data(base64Encoded: parts[4]), secret.count == 16
        else { throw Failure("This is not the code of a Mac app.") }
        app = AppInvite(approve: try PublicKey(parts[1]), read: try PublicKey(parts[2]))
        (gateway, self.secret) = (try GatewayKey(parts[3]), secret)
    }

    public var code: String { "VAKHTER-MAC/1 \(app.approve) \(app.read) \(gateway) \(secret.base64EncodedString())" }

    private func message(_ versions: [Signed]) -> Data {
        versions.reduce(Data("vakhter mac welcome 1\n\(gateway)\n".utf8)) { $0 + $1.hash.bytes }
    }

    /// What the phone sends after it signed the roster that adds the Mac.
    public func welcome(_ chain: Chain) -> MacWelcome {
        let check = HMAC<SHA256>.authenticationCode(for: message(chain.signed), using: SymmetricKey(data: secret))
        return MacWelcome(app: app.read.id, roster: chain.signed, check: Data(check))
    }

    /// Gives the roster of the welcome when the phone that saw this code made it.
    public func open(_ welcome: MacWelcome) throws -> Chain {
        guard HMAC<SHA256>.isValidAuthenticationCode(welcome.check, authenticating: message(welcome.roster), using: SymmetricKey(data: secret))
        else { throw Failure("This list is not from the device that scanned the code. Scan the code again.") }
        let chain = try Chain(welcome.roster)
        guard chain.roster.approvers.contains(where: { $0.approve == app.approve && $0.read == app.read && $0.kind == .mac }),
              chain.roster.gateways.contains(where: { $0.key == gateway })
        else { throw Failure("This Mac is not on the list.") }
        return chain
    }
}

/// How a new Mac app gets its first roster. Its gateway only carries it.
public struct MacWelcome: Codable, Equatable, Sendable {
    let app: Hash // the read key of the Mac app
    let roster: [Signed]
    let check: Data
}

/// The code that a new iPhone or iPad shows to one that is on the roster.
public struct AppInvite: Equatable, Sendable {
    public let approve: PublicKey
    public let read: PublicKey

    public init(approve: PublicKey, read: PublicKey) { (self.approve, self.read) = (approve, read) }

    public init(code: String) throws {
        let parts = code.split(separator: " ").map(String.init)
        guard parts.count == 3, parts[0] == "VAKHTER-APP/1" else { throw Failure("This is not the code of a new device.") }
        self.init(approve: try PublicKey(parts[1]), read: try PublicKey(parts[2]))
    }

    public var code: String { "VAKHTER-APP/1 \(approve) \(read)" }
}

/// The code that the first phone shows back: where the new one gets the roster,
/// and the fingerprint that it must have.
public struct ScanBack: Equatable, Sendable {
    public let host: Host
    public let key: GatewayKey
    public let roster: Hash

    public init(host: Host, key: GatewayKey, roster: Hash) { (self.host, self.key, self.roster) = (host, key, roster) }

    public init(code: String) throws {
        let parts = code.split(separator: " ").map(String.init)
        guard parts.count == 4, parts[0] == "VAKHTER-ROSTER/1" else { throw Failure("This is not the code of your other device.") }
        self.init(host: try Host(parts[1]), key: try GatewayKey(parts[2]), roster: try Hash(parts[3]))
    }

    public var code: String { "VAKHTER-ROSTER/1 \(host) \(key) \(roster)" }
}
