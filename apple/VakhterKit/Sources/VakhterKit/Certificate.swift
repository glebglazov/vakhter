import Foundation

/// Just enough DER to write the two certificates of this app. The bytes are those
/// that Go writes for the same values, and the shared examples hold both to it.
private enum DER {
    static func item(_ tag: UInt8, _ parts: Data...) -> Data {
        let body = parts.reduce(Data(), +)
        var size = Data()
        if body.count < 0x80 {
            size.append(UInt8(body.count))
        } else {
            let digits = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0.drop { $0 == 0 }) }
            size = Data([0x80 | UInt8(digits.count)]) + digits
        }
        return Data([tag]) + size + body
    }

    static func sequence(_ parts: Data...) -> Data { item(0x30, parts.reduce(Data(), +)) }

    /// A positive number in its shortest form.
    static func integer(_ bytes: Data) -> Data {
        let digits = Data(bytes.drop { $0 == 0 })
        return item(0x02, (digits.first ?? 0x80) >= 0x80 ? Data([0]) + digits : digits)
    }

    static func time(_ at: Date) -> Data {
        var utc = Calendar(identifier: .gregorian)
        utc.timeZone = .gmt
        let c = utc.dateComponents([.year, .month, .day, .hour, .minute, .second], from: at)
        let rest = String(format: "%02d%02d%02d%02d%02dZ", c.month!, c.day!, c.hour!, c.minute!, c.second!)
        return c.year! < 2050
            ? item(0x17, Data((String(format: "%02d", c.year! % 100) + rest).utf8))
            : item(0x18, Data((String(format: "%04d", c.year!) + rest).utf8))
    }

    /// One item at the start of `data`: its tag, its content and all of its bytes.
    /// It takes those bytes off `data`.
    static func take(_ data: inout Data) throws -> (tag: UInt8, body: Data, whole: Data) {
        let bad = Failure("The app cannot read this certificate.")
        let all = Data(data) // its indices start at 0
        guard all.count >= 2 else { throw bad }
        var size = Int(all[1]), start = 2
        if size >= 0x80 {
            let digits = size - 0x80
            guard (1...3).contains(digits), all.count >= 2 + digits else { throw bad }
            size = all[2..<2 + digits].reduce(0) { $0 << 8 | Int($1) }
            start += digits
        }
        guard all.count >= start + size else { throw bad }
        data = Data(all[(start + size)...])
        return (all[0], Data(all[start..<start + size]), Data(all[..<(start + size)]))
    }
}

/// What a certificate of this app says, before the signature.
struct CertificateText {
    let tbs: Data
    let subject: Data // DER

    private static let ecdsa = DER.sequence(DER.item(0x06, Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])))
    private static let day: TimeInterval = 24 * 3600

    /// The root of a device: its approve key in a certificate of its own.
    static func root(_ key: PublicKey, device: String, at: Date, serial: Data = .serial()) -> CertificateText {
        var name = device
        while name.utf8.count > 32 { name.unicodeScalars.removeLast() }
        let id = key.id.bytes.prefix(4).map { String(format: "%02x", $0) }.joined()
        let subject = subject("vakhter root \(name) \(id)")
        return CertificateText(
            serial, issuer: subject, subject, at, life: 20 * 365 * day, key, path: 1, [])
    }

    /// The CA of one gateway under a root, for these hosts and no others.
    static func ca(_ key: PublicKey, gateway: String, hosts: [String], under root: (subject: Data, key: PublicKey), at: Date, serial: Data = .serial()) -> CertificateText {
        // The name of a gateway is a host name, so it is ASCII.
        let subject = subject("vakhter gateway CA \(gateway.prefix(32))")
        let names = hosts.reduce(Data()) { $0 + DER.sequence(DER.item(0x82, Data($1.utf8))) }
        return CertificateText(
            serial, issuer: root.subject, subject, at, life: 5 * 365 * day, key, path: 0, [
                ext(0x23, critical: false, DER.sequence(DER.item(0x80, root.key.id.bytes.prefix(20)))),
                ext(0x1E, critical: true, DER.sequence(DER.item(0xA0, names))),
            ])
    }

    private init(_ serial: Data, issuer: Data, _ subject: Data, _ at: Date, life: TimeInterval, _ key: PublicKey, path: UInt8, _ rest: [Data]) {
        let p256 = DER.sequence(
            DER.item(0x06, Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])), DER.item(0x06, Data([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])))
        let extensions = [
            Self.ext(0x0F, critical: true, DER.item(0x03, Data([1, 0x06]))), // it signs certificates and lists of them
            Self.ext(0x13, critical: true, DER.sequence(DER.item(0x01, Data([0xFF])), DER.item(0x02, Data([path])))),
            Self.ext(0x0E, critical: false, DER.item(0x04, key.id.bytes.prefix(20))),
        ] + rest
        self.subject = subject
        tbs = DER.sequence(
            DER.item(0xA0, DER.integer(Data([2]))), DER.integer(serial), Self.ecdsa, issuer,
            DER.sequence(DER.time(at - 3600), DER.time(at + life)), subject,
            DER.sequence(p256, DER.item(0x03, Data([0]) + key.point)),
            DER.item(0xA3, DER.sequence(extensions.reduce(Data(), +))))
    }

    func signed(_ signature: Data) -> Data { DER.sequence(tbs, Self.ecdsa, DER.item(0x03, Data([0]) + signature)) }

    /// An extension of X.509: 2.5.29.`id`.
    private static func ext(_ id: UInt8, critical: Bool, _ value: Data) -> Data {
        DER.sequence(DER.item(0x06, Data([0x55, 0x1D, id])), critical ? DER.item(0x01, Data([0xFF])) : Data(), DER.item(0x04, value))
    }

    private static func subject(_ common: String) -> Data {
        func part(_ id: UInt8, _ text: String) -> Data {
            let plain = text.utf8.allSatisfy { c in
                (0x30...0x39).contains(c) || (0x41...0x5A).contains(c) || (0x61...0x7A).contains(c) || " '()+,-./:=?".utf8.contains(c)
            }
            return DER.item(0x31, DER.sequence(DER.item(0x06, Data([0x55, 0x04, id])), DER.item(plain ? 0x13 : 0x0C, Data(text.utf8))))
        }
        return DER.sequence(part(0x0A, "vakhter"), part(0x03, common))
    }
}

private extension Data {
    static func serial() -> Data { Data((0..<16).map { _ in UInt8.random(in: 0...255) }) }
}

/// The root certificate of a device. Trust in it once is trust in each gateway CA
/// that the device signs later.
public struct Root: Hashable, Sendable {
    let der: Data
    let key: PublicKey
    let subject: Data // DER
    let start: Data // DER, which sorts as the time does

    /// Reads a certificate that `key` signed for itself. A gateway gives it back, so
    /// it can be anything.
    init(_ der: Data, of key: PublicKey) throws {
        var rest = der
        var certificate = try DER.take(&rest).body
        let tbs = try DER.take(&certificate)
        _ = try DER.take(&certificate)
        let signature = try DER.take(&certificate).body.dropFirst()
        var text = tbs.body
        for _ in 0..<3 { _ = try DER.take(&text) } // the version, the serial and the algorithm
        let issuer = try DER.take(&text).whole
        var life = try DER.take(&text).body
        let start = try DER.take(&life).whole, subject = try DER.take(&text).whole
        guard rest.isEmpty, issuer == subject, try DER.take(&text).body.suffix(65) == key.point, key.checks(Data(signature), of: tbs.whole)
        else { throw Failure("This is not the root certificate of this device.") }
        (self.der, self.key, self.subject, self.start) = (der, key, subject, start)
    }

    /// The one of `key` in what the gateways have. The gateways count the oldest.
    public static func find(_ all: [Data], of key: PublicKey) -> Root? {
        all.compactMap { try? Root($0, of: key) }
            .min { ($0.start + $0.der).lexicographicallyPrecedes($1.start + $1.der) }
    }

    /// The 16 digits that the owner compares with the ones in the terminal.
    public var code: String { String(Hash(of: der).description.prefix(16)) }
}

/// A gateway that asks for a CA. Another gateway can ask for it while it is off.
public struct CANeed: Codable, Hashable, Sendable {
    public let gateway: String
    let key: GatewaySigned
    public let hosts: [String]

    /// The CA key, and when the gateway said it.
    func said(_ roster: Roster) throws -> (key: PublicKey, time: Int64) {
        struct Said: Decodable { let kind: String, gateway: String, key: PublicKey, time: Int64 }
        guard let g = roster.gateways.first(where: { $0.name == gateway })
        else { throw Failure("\(named(gateway)) is not on your list of computers.") }
        let said = try JSONDecoder().decode(Said.self, from: g.key.open(key))
        guard said.kind == "vakhter/ca-key/1", said.gateway == gateway else { throw Failure("“\(gateway)” did not say this CA key.") }
        return (said.key, said.time)
    }
}

/// What a gateway says about the roots and CAs that it has.
public struct CAState: Decodable, Sendable {
    let tag: String
    public let roots: [Data]?
    public let needs: [CANeed]?
}

struct CABundle: Codable {
    let roots: [Data]
    let cas: [Data]
}

/// The certificates that one touch signs: the root of this device when it has
/// none yet, and a CA for each gateway that needs one.
public struct CAChange: Hashable, Sendable {
    public struct CA: Hashable, Sendable {
        public let gateway: String
        public let hosts: [String]
        let key: PublicKey
    }

    public let cas: [CA]
    /// nil: this touch makes it.
    public let root: Root?
    let device: String

    /// `texts` are the policies that the owner approved or approves now. Each host must
    /// be in them as a word, for a gateway that was taken over can ask for any host.
    public init(_ needs: [CANeed], roots: [Data], texts: [PolicyFiles], roster: Roster, key: PublicKey) throws {
        guard let me = roster.approvers.first(where: { $0.approve == key }), me.kind == .phone
        else { throw Failure("Only an iPhone or iPad on the list can sign a CA.") }
        let words = Set(texts.flatMap(\.values).flatMap { String(decoding: $0, as: UTF8.self).split { !$0.isHost }.map(String.init) })
        var all: [String: (time: Int64, ca: CA)] = [:]
        for n in needs {
            let said = try n.said(roster)
            if let strange = n.hosts.first(where: { !words.contains($0) || !$0.contains(".") || $0.hasPrefix(".") }) {
                throw Failure("\(named(n.gateway)) asks for a CA for \(named(strange)), and that host is not in your policy. Do not go on before you know why.")
            }
            guard !n.hosts.isEmpty, all[n.gateway].map({ $0.time < said.time || $0.time == said.time && $0.ca.hosts.count < n.hosts.count }) ?? true
            else { continue }
            all[n.gateway] = (said.time, CA(gateway: n.gateway, hosts: n.hosts, key: said.key))
        }
        cas = all.values.map(\.ca).sorted { $0.gateway < $1.gateway }
        (root, device) = (Root.find(roots, of: key), me.name)
    }

    /// Signs all of it, and `more` in front of it, with one touch.
    func sign(with more: [Data] = [], key: any SigningKey, reason: String) async throws -> (more: [Data], bundle: CABundle) {
        let now = Date.now
        let new = root == nil ? CertificateText.root(key.publicKey, device: device, at: now) : nil
        // A CA has only the name and the key of its root, and not its signature.
        let parent = (subject: new?.subject ?? root!.subject, key: key.publicKey)
        let texts = cas.map { CertificateText.ca($0.key, gateway: $0.gateway, hosts: $0.hosts, under: parent, at: now) }
        let all = (new.map { [$0] } ?? []) + texts
        let signatures = try await key.sign(more + all.map(\.tbs), reason: reason)
        let signed = zip(all, signatures.dropFirst(more.count)).map { $0.signed($1) }
        return (Array(signatures.prefix(more.count)), CABundle(
            roots: [root?.der ?? signed[0]], cas: Array(signed.dropFirst(new == nil ? 0 : 1))))
    }
}

private extension Character {
    /// Can be a part of a host name.
    var isHost: Bool { isASCII && (isLetter || isNumber) || self == "." || self == "-" || self == "_" }
}
