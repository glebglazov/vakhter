import Foundation

/// Sends one POST and gives the status and the body.
public typealias Transport = @Sendable (URL, Data) async throws -> (Int, Data)

/// HTTPS with the checks of the system. A pull stays open for 25 seconds.
public let network: Transport = { url, body in
    var r = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 40)
    r.httpMethod = "POST"
    r.setValue("application/json", forHTTPHeaderField: "Content-Type")
    r.httpBody = body
    let (data, response) = try await URLSession.shared.data(for: r)
    return ((response as? HTTPURLResponse)?.statusCode ?? 0, data)
}

/// The gateway does not know this app, or takes no answer to its invite now. It
/// gives no reason.
public struct Refused: LocalizedError, Equatable {
    public var errorDescription: String? { "The computer refused this app." }
}

public struct AppRequest: Decodable, Hashable, Sendable {
    public let nonce: String
    public let text: String
    public let expires: Int64
    /// The request is a policy change, and the app signs a policy version for it.
    public let policy: PolicyOffer?
    /// The request is a new vakhter for each computer. Only an iPhone or iPad signs it.
    public let release: ReleaseOffer?
    /// A lead gateway asks to send secrets, and the app signs this.
    public let send: Send?
    /// All that waits there, and the app signs each part of it with one touch.
    public let batch: BatchOffer?
    /// What the text says, for the call of a command.
    public let ask: Ask?
    /// nil: the request is no approval on use, or the gateway has an old vakhter.
    public let wait: RequestWait?

    private enum CodingKeys: CodingKey { case nonce, text, expires, policy, release, send, batch, ask, wait }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        nonce = try c.decode(String.self, forKey: .nonce)
        text = try c.decode(String.self, forKey: .text)
        expires = try c.decode(Int64.self, forKey: .expires)
        policy = try c.decodeIfPresent(PolicyOffer.self, forKey: .policy)
        release = try c.decodeIfPresent(ReleaseOffer.self, forKey: .release)
        send = try c.decodeIfPresent(Send.self, forKey: .send)
        batch = try c.decodeIfPresent(BatchOffer.self, forKey: .batch)
        ask = Ask.known(in: c, .ask)
        wait = try c.decodeIfPresent(RequestWait.self, forKey: .wait)
    }

    public var ends: Date { Date(timeIntervalSince1970: TimeInterval(expires)) }

    /// The policy change of the request, alone or in a batch.
    public var policyOffer: PolicyOffer? { policy ?? batch?.policy }

    /// The app signs the change itself, and its text does not count.
    public var isChange: Bool { policy != nil || release != nil || send != nil || batch != nil }
}

extension Sequence<AppRequest> {
    /// Those that an approval can still serve. The gateway takes the others away, but
    /// an app that comes back from the background did not hear of it yet.
    public func waiting(at now: Date) -> [AppRequest] { filter { $0.ends > now } }
}

/// If a tap lets a command go on now, or only the next try. The app does not sign it.
public struct RequestWait: Decodable, Hashable, Sendable {
    /// The calls that wait now.
    public let calls: Int
    /// When the last call came, in Unix seconds.
    public let tried: Int64

    public var words: String {
        calls > 0 ? "A command waits for you now." : "No command waits now. Your tap lets the next try in."
    }

    /// nil while a command waits: the last try is that one.
    public var lastTry: Date? { calls > 0 ? nil : Date(timeIntervalSince1970: TimeInterval(tried)) }
}

/// A policy change that waits on a gateway.
public struct PolicyOffer: Codable, Hashable, Sendable {
    public let files: PolicyFiles
    /// What the approval also does on that gateway, in its own words.
    public let here: [String]?
    /// The gateways that need a new CA for it. Only an iPhone or iPad signs one, so a
    /// Mac app cannot approve this change. nil: none, or the gateway has an old vakhter.
    public let cas: [CANeed]?
}

/// The policy of one gateway, as it says.
public struct GatewayPolicy: Decodable, Sendable {
    /// Changes with the rest.
    public let tag: String
    /// The number of the version that runs.
    public let runs: UInt64
    let versions: [Signed]?
    let files: PolicyFiles?
    /// What runs only there, as lines of a diff.
    public let local: [String]?

    /// The version from an app that it runs; nil: none.
    public func shared() throws -> SharedPolicy? {
        guard let versions, !versions.isEmpty else { return nil }
        let chain = try PolicyChain(versions)
        try chain.checkWhole()
        return try SharedPolicy(chain, files ?? [:])
    }
}

public struct PullAnswer: Decodable, Sendable {
    public let roster: [Signed]?
    public let requests: [AppRequest]
    /// Changes when a RequestWait in `requests` has other words. nil: no request has
    /// one, or the gateway has an old vakhter.
    let waits: String?
    /// This computer sends notices through Apple, so it wants the PushAddress.
    public let notices: Bool?
    /// The notices of this computer reach the apps, so it wants the NoticeKey.
    public let noticeKey: Bool?
    /// For a Mac app that has no roster yet.
    public let welcome: MacWelcome?
    /// nil: the app has it already, or the gateway has an old vakhter.
    public let policy: GatewayPolicy?
    /// nil: the gateway has an old vakhter.
    public let program: ProgramState?
    /// nil: the app has it already, or the gateway has an old vakhter.
    public let cas: CAState?

    enum CodingKeys: String, CodingKey { case roster, requests, waits, notices, noticeKey = "notice_key", welcome, policy, program, cas }
}

/// What an app shows of one gateway since its last pull that failed. After a
/// failure it starts empty, and this also drops the tags: the gateway can now have
/// an old vakhter, which refuses a pull with a field that it does not know.
public struct Shown: Sendable {
    let requests: [String] // their nonces
    let waits: String?
    public let cas: CAState? // nil: the gateway has an old vakhter, or gave no answer yet

    public init() { (requests, waits, cas) = ([], nil, nil) }
    public init(_ answer: PullAnswer, after old: Shown = Shown()) {
        (requests, waits, cas) = (answer.requests.map(\.nonce), answer.waits, answer.cas ?? old.cas)
    }
}

/// Where Apple delivers the notices of this app on this device.
public struct PushAddress: Codable, Sendable {
    let token: String // hex
    let app: String // the app ID
    let development: Bool // Xcode installed the app

    public init(token: String, app: String, development: Bool) {
        (self.token, self.app, self.development) = (token, app, development)
    }
}

/// One gateway on the roster, as an app calls it.
public struct GatewayClient: Sendable {
    public let host: Host
    let key: GatewayKey
    let read: any SigningKey
    let transport: Transport

    public init(host: Host, key: GatewayKey, read: any SigningKey, transport: @escaping Transport = network) {
        (self.host, self.key, self.read, self.transport) = (host, key, read, transport)
    }

    private struct PullRequest: Encodable {
        let roster: Hash?
        let requests: [String]
        let ends: Int64?
        let policy: String?
        let waits: String?
        let cas: String?
    }

    /// Waits until the gateway has something that the app does not show yet, or
    /// for 25 seconds. `policy` is the tag of the last GatewayPolicy from there, and
    /// `ends` is when Apple stops this app.
    public func pull(has roster: Hash?, policy: String? = nil, showing: Shown = Shown(), ends: Date? = nil) async throws -> PullAnswer {
        let body = PullRequest(
            roster: roster, requests: showing.requests, ends: ends.map { Int64($0.timeIntervalSince1970) }, policy: policy, waits: showing.waits, cas: showing.cas?.tag)
        guard let out: PullAnswer = try await call("/app/pull", body) else { throw Failure("The answer of the computer is empty.") }
        return out
    }

    /// Gives the gateway one approval.
    public func approve(_ signed: Signed) async throws {
        let _: Empty? = try await call("/app/approve", signed)
    }

    /// A signed policy version, release or send, with what a gateway needs to take it.
    private struct VersionApproval: Encodable {
        let kind: Kind, body: Data, by: Hash, sig: Data
        let nonce: String?
        let before: [Signed]
        let files: PolicyFiles?

        init(_ s: Signed, nonce: String?, before: [Signed], files: PolicyFiles?) {
            (kind, body, by, sig) = (s.kind, s.body, s.by, s.sig)
            (self.nonce, self.before, self.files) = (nonce, before, files)
        }
    }

    /// Signs a policy change and gives it to the gateway. `nonce` names the request
    /// that it approves. nil: it is a repair, and the app brings the files.
    /// The same touch signs `cas`, and the gateway gets them first: it takes no policy
    /// with a host that no CA covers.
    public func approve(_ c: PolicyChange, with cas: CAChange? = nil, nonce: String?, key: any SigningKey) async throws {
        let reason = "Approve policy version \(c.body.version) for each computer"
        var signed = try Signed.draft(.policy, c.body, key: key)
        if let cas {
            let (sig, bundle) = try await cas.sign(with: [signed.message], key: key, reason: reason)
            signed = signed.with(sig[0])
            let _: Empty? = try await call("/app/cas", bundle)
        } else {
            signed = signed.with(try await key.sign(signed.message, reason: reason))
        }
        let _: Empty? = try await call(
            "/app/approve", VersionApproval(signed, nonce: nonce, before: c.before, files: nonce == nil ? c.files : nil))
    }

    /// Signs the CAs of the gateways, and gives them to each of `clients`. One that takes
    /// them is enough, for the gateways also bring them to each other.
    public static func approve(_ c: CAChange, key: any SigningKey, at clients: [GatewayClient]) async throws {
        let (_, bundle) = try await c.sign(key: key, reason: "Sign the certificates of each computer")
        var taken = false, problem: any Error = Failure("No computer answers, so nothing changed. Is Tailscale on?")
        for client in clients {
            do {
                let _: Empty? = try await client.call("/app/cas", bundle)
                taken = true
            } catch { problem = error }
        }
        if !taken { throw problem }
    }

    /// Signs a release, and gives it to the gateway that asks for it.
    public func approve(_ c: ReleaseChange, nonce: String, key: any SigningKey) async throws {
        let signed = try await Signed.make(.release, c.body, key: key, reason: "Install release \(c.body.number) on each computer")
        let _: Empty? = try await call("/app/approve", VersionApproval(signed, nonce: nonce, before: c.before, files: nil))
    }

    /// Signs a send of secrets, and gives it to the lead gateway that asks for it.
    public func approve(_ c: SendChange, nonce: String, key: any SigningKey) async throws {
        let signed = try await Signed.make(.send, c.send, key: key, reason: "Send secrets to \(c.names)")
        let _: Empty? = try await call("/app/approve", VersionApproval(signed, nonce: nonce, before: [], files: nil))
    }

    private struct BatchApproval: Encodable {
        let nonce: String
        let parts: [VersionApproval]
    }

    /// Signs each part of a batch with one touch, and gives them to the gateway
    /// together: it takes all of them or none. The same touch signs `cas`, as for a
    /// policy change alone.
    public func approve(_ c: BatchChange, with cas: CAChange? = nil, gateway: GatewayKey, nonce: String, key: any SigningKey) async throws {
        let drafts = try c.drafts(gateway: gateway, nonce: nonce, key: key)
        let messages = drafts.map(\.signed.message), reason = "Approve all that waits, with the code \(c.code)"
        let signatures: [Data]
        if let cas {
            let (own, bundle) = try await cas.sign(with: messages, key: key, reason: reason)
            signatures = own
            let _: Empty? = try await call("/app/cas", bundle)
        } else {
            signatures = try await key.sign(messages, reason: reason)
        }
        let parts = zip(drafts, signatures).map { VersionApproval($0.signed.with($1), nonce: nil, before: $0.before, files: nil) }
        let _: Empty? = try await call("/app/approve-batch", BatchApproval(nonce: nonce, parts: parts))
    }

    /// Brings a policy that another gateway gave to one that is behind.
    public func bring(_ p: SharedPolicy) async throws {
        let _: Empty? = try await call(
            "/app/approve", VersionApproval(p.newest.signed, nonce: nil, before: p.chain.signed.dropLast(), files: p.files))
    }

    /// Tells the gateway where to send its notices.
    public func push(_ address: PushAddress) async throws {
        let _: Empty? = try await call("/app/push", address)
    }

    /// Gives the gateway the key that encrypts the words of its notices.
    public func noticeKey(_ key: PublicKey) async throws {
        let _: Empty? = try await call("/app/notice-key", ["key": key])
    }

    /// What the owner was asked there, the newest first.
    public func history() async throws -> [Past] {
        struct Answer: Decodable { let past: [Past] }
        do {
            let answer: Answer? = try await call("/app/history", Empty())
            return answer?.past ?? []
        } catch let f as Failure where f.text.hasPrefix("no route") { // through the control socket
            throw Failure("This computer has an old vakhter. Update it first.")
        }
    }

    /// What that computer runs and what needs the owner there.
    public func state(compare: SecretsCompare) async throws -> ComputerState {
        struct Ask: Encodable { let compare: SecretsCompare }
        do {
            guard var out: ComputerState = try await call("/app/state", Ask(compare: compare)) else { throw Failure("The answer of the computer is empty.") }
            out.state.name = host.gateway // it cannot speak for another one
            return out
        } catch let f as Failure where f.text.hasPrefix("no route") { // through the control socket
            throw Failure("This computer has an old vakhter. Update it first.")
        } catch let f as Failure where f.isSaid {
            throw Failure(said(f.text))
        }
    }

    private struct OpenAnswer: Decodable { let open: [Access] }

    /// The approvals that still let calls through there, the newest first.
    public func openAccesses() async throws -> [Access] {
        let answer: OpenAnswer? = try await call("/app/open", Empty())
        return answer?.open ?? []
    }

    /// Ends one of them, and gives the ones that are open after it.
    public func close(_ access: Access) async throws -> [Access] {
        struct Close: Encodable { let id: String }
        let answer: OpenAnswer? = try await call("/app/close", Close(id: access.id))
        return answer?.open ?? []
    }

    /// Gives the gateway of a Mac the roster that adds the app there.
    public func welcome(_ welcome: MacWelcome) async throws {
        let _: Empty? = try await call("/app/welcome", welcome)
    }

    private struct Empty: Codable {}

    struct SignedCall: Codable {
        let payload: Data
        let by: Hash
        let sig: Data

        static func message(_ payload: Data) -> Data { Data("vakhter app call 1\n".utf8) + payload }
    }

    private struct Call<Body: Encodable>: Encodable {
        let gateway: GatewayKey
        let route: String
        let time: Int64
        let nonce: String
        let body: Body
    }

    private func call<Out: Decodable>(_ route: String, _ body: some Encodable) async throws -> Out? {
        let nonce = UUID().uuidString
        let payload = try JSONEncoder().encode(
            Call(gateway: key, route: route, time: Int64(Date.now.timeIntervalSince1970), nonce: nonce, body: body))
        let sig = try await read.sign(SignedCall.message(payload), reason: "")
        let data = try await post(host, route, SignedCall(payload: payload, by: read.publicKey.id, sig: sig), transport)
        return try openAnswer(data, from: key, nonce: nonce)
    }
}

private func post(_ host: Host, _ route: String, _ body: some Encodable, _ transport: Transport) async throws -> Data {
    let (status, data) = try await transport(host.url.appending(path: route), JSONEncoder().encode(body))
    switch status {
    case 200: return data
    case 403: throw Refused()
    case 404: throw Failure("This computer has an old vakhter. Update it first.")
    default: throw Failure("The computer answered with the status \(status).")
    }
}

private struct Answer<Body: Decodable>: Decodable {
    let kind: String
    let nonce: String
    let error: String?
    let body: Body?
}

/// Checks that the gateway signed this answer, and that it is for this call.
func openAnswer<Body: Decodable>(_ data: Data, from key: GatewayKey, nonce: String) throws -> Body? {
    let payload = try key.open(JSONDecoder().decode(GatewaySigned.self, from: data))
    let answer = try JSONDecoder().decode(Answer<Body>.self, from: payload)
    guard answer.kind == "vakhter/app-answer/1", answer.nonce == nonce
    else { throw Failure("The computer sent the answer to another call.") }
    if let error = answer.error, !error.isEmpty { throw Failure(error, isSaid: true) }
    return answer.body
}

extension Invite {
    /// Makes the invite from what a person typed. The gateway then gives its key,
    /// with a check that only the holder of the secret can make.
    public init(host: Host, typed: String, transport: Transport = network) async throws {
        let secret = try Self.secret(typed: typed)
        let data = try await post(host, "/app/invite", [String: String](), transport)
        let offer = try JSONDecoder().decode(KeyOffer.self, from: data)
        self.init(host: host, key: offer.key, secret: secret)
        guard fits(offer) else { throw Failure("The code does not fit this computer. Look at the code again.") }
    }

    /// Answers the invite. It returns only when the gateway signed that it took
    /// this roster and no other: only then may the app show the digits.
    public func answer(with chain: Chain, transport: Transport = network) async throws {
        let data: Data
        do {
            data = try await post(host, "/app/pair", welcome(chain.signed), transport)
        } catch is Refused {
            throw Failure("Not paired. The code is old, or somebody else used it first. Run “sudo vakhter setup” again.")
        }
        struct Empty: Decodable {}
        let _: Empty? = try openAnswer(data, from: key, nonce: chain.newest.hash.description)
    }
}
