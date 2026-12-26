import Foundation
import LocalAuthentication
import Observation
import VakhterKit

/// What this device keeps: the roster and where the gateways are. It holds no
/// secret; the keys are in the Secure Enclave.
struct Book {
    var chain: Chain
    var hosts: [String: Host] // by gateway name; the others are on the same tailnet
    let me: AppInvite // the public keys of this device

    var roster: Roster { chain.roster }
    var myName: String? { roster.approvers.first { $0.approve == me.approve }?.name }

    func host(of gateway: String) throws -> Host {
        if let h = hosts[gateway] { return h }
        guard let any = hosts.values.min(by: { $0.description < $1.description })
        else { throw Failure("This app does not know the address of “\(gateway)”.") }
        return try any.neighbour(gateway)
    }

    private struct File: Codable {
        let roster: [Signed]
        let hosts: [String: Host]
        let approve: PublicKey
        let read: PublicKey
    }

    private static let url = URL.applicationSupportDirectory.appending(path: "book.json")

    static func load() throws -> Book? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let f = try JSONDecoder().decode(File.self, from: Data(contentsOf: url))
        return Book(chain: try Chain(f.roster), hosts: f.hosts, me: AppInvite(approve: f.approve, read: f.read))
    }

    func save() throws {
        try FileManager.default.createDirectory(at: .applicationSupportDirectory, withIntermediateDirectories: true)
        try JSONEncoder().encode(File(roster: chain.signed, hosts: hosts, approve: me.approve, read: me.read))
            .write(to: Self.url, options: .atomic)
    }

    static func delete() { try? FileManager.default.removeItem(at: url) }
}

struct Keys {
    let approve: EnclaveKey
    let read: EnclaveKey

    var publicKeys: AppInvite { AppInvite(approve: approve.publicKey, read: read.publicKey) }
}

/// A request with the gateway that asks it.
struct Waiting: Identifiable, Hashable {
    let gateway: Roster.Gateway
    let request: AppRequest
    var id: String { "\(gateway.key) \(request.nonce)" }
}

@MainActor @Observable
class Model {
    enum Reach: Equatable {
        case connecting, online
        case refused // it does not know this app
        case split(Chain)
        case failed(String)
    }

    var book: Book?
    private(set) var problem: String?
    var reach: [String: Reach] = [:]
    private var requests: [String: [AppRequest]] = [:] // by gateway name
    @ObservationIgnored private(set) var keys: Keys?
    let ends = Profile.end

    init() {
        do {
            book = try Book.load()
            guard let book else { return }
            guard let approve = try EnclaveKey(existing: .approve), let read = try EnclaveKey(existing: .read) else {
                problem = "Its keys are gone. This happens when you change \(Self.biometry) or restore a backup. Take this device off the list on another iPhone or iPad, and add it again. If you have no other one, run “sudo vakhter pair --replace” on each computer."
                return
            }
            let keys = Keys(approve: approve, read: read)
            guard keys.publicKeys == book.me else { throw Failure("The keys of this device are not the keys on its list.") }
            self.keys = keys
        } catch {
            problem = "The app cannot read its data: \(error.localizedDescription)"
        }
    }

    var waiting: [Waiting] {
        (book?.roster.gateways ?? []).flatMap { g in (requests[g.name] ?? []).map { Waiting(gateway: g, request: $0) } }
            .sorted { $0.request.expires < $1.request.expires }
    }

    static var biometry: String {
        let c = LAContext()
        _ = c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return c.biometryType == .touchID ? "Touch ID" : "Face ID"
    }

    func startAgain() {
        Book.delete()
        (book, keys, problem, reach, requests) = (nil, nil, nil, [:], [:])
    }

    /// The keys of this device. A device that is on no roster makes new ones, so
    /// keys that a deleted app left behind never count again.
    func myKeys() throws -> Keys {
        if let keys { return keys }
        var error: NSError?
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        else { throw Failure("Turn on \(Self.biometry) and a passcode in Settings first. \(error?.localizedDescription ?? "")") }
        let new = Keys(approve: try EnclaveKey(new: .approve), read: try EnclaveKey(new: .read))
        keys = new
        return new
    }

    func keep(_ chain: Chain, host: Host? = nil) throws {
        var b = try book ?? Book(chain: chain, hosts: [:], me: myKeys().publicKeys)
        b.chain = chain
        if let host { b.hosts[host.gateway] = host }
        try b.save()
        book = b
    }

    /// A gateway answered a pull of this app.
    func answered(_ g: Roster.Gateway, _ answer: PullAnswer, _ client: GatewayClient) async {}

    // MARK: Requests

    func approve(_ w: Waiting) async throws {
        guard let book, let keys else { return }
        let r = Request(gateway: w.gateway.key, nonce: w.request.nonce, text: w.request.text)
        let signed = try await Signed.make(.request, r, key: keys.approve, reason: "Approve the request of \(w.gateway.name)")
        try await GatewayClient(host: book.host(of: w.gateway.name), key: w.gateway.key, read: keys.read).approve(signed)
        requests[w.gateway.name]?.removeAll { $0.nonce == w.request.nonce }
    }

    /// Keeps one open call to each gateway until the task ends.
    func watch() async {
        guard let book else { return }
        requests = requests.filter { r in book.roster.gateways.contains { $0.name == r.key } }
        await withTaskGroup(of: Void.self) { group in
            for g in book.roster.gateways { group.addTask { await self.watch(g) } }
        }
    }

    private func watch(_ g: Roster.Gateway) async {
        var showing: [AppRequest] = [] // a new watch shows all again
        while !Task.isCancelled {
            guard let book, let read = keys?.read else { return }
            do {
                let client = GatewayClient(host: try book.host(of: g.name), key: g.key, read: read)
                // A gateway answers at once when the app says that it has nothing. So
                // the first call shows quickly if the gateway is there.
                let has = reach[g.name] == .online ? book.chain.newest.hash : nil
                let answer = try await client.pull(has: has, showing: showing.map(\.nonce), ends: ends)
                if Task.isCancelled { return }
                showing = answer.requests
                requests[g.name] = showing
                await answered(g, answer, client)
                if try await meet(answer.roster ?? [], client, g) { continue }
            } catch is Refused {
                if Task.isCancelled { return }
                (reach[g.name], requests[g.name], showing) = (.refused, [], [])
            } catch {
                if Task.isCancelled { return }
                (reach[g.name], requests[g.name], showing) = (.failed(error.localizedDescription), [], [])
            }
            try? await Task.sleep(for: .seconds(3))
        }
    }

    /// Brings the roster here and at the gateway together. False: wait before the
    /// next call, for the gateway would answer it at once.
    private func meet(_ theirs: [Signed], _ client: GatewayClient, _ g: Roster.Gateway) async throws -> Bool {
        guard !theirs.isEmpty, var chain = book?.chain else {
            reach[g.name] = .online
            return true
        }
        switch try chain.meet(theirs) {
        case .took:
            reach[g.name] = .online
            try keep(chain) // this ends the watch, and a new one starts
        case .send(let missing):
            for s in missing { try await client.approve(s) }
            reach[g.name] = .online
        case .split(let other):
            reach[g.name] = .split(other)
            return false
        }
        return true
    }
}

/// The provisioning profile in the app. When it ends, Apple stops the app.
enum Profile {
    static let warning: TimeInterval = 30 * 24 * 3600

    /// nil in a simulator, which needs no profile.
    static let end = read()?["ExpirationDate"] as? Date

    /// Xcode installed the app, and not TestFlight. Apple then delivers its
    /// notices through another server.
    static let development = (read()?["Entitlements"] as? [String: Any])?["aps-environment"] as? String == "development"

    private static func read() -> [String: Any]? {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              // The property list is in clear text in a signed envelope.
              let start = data.range(of: Data("<?xml".utf8)), let stop = data.range(of: Data("</plist>".utf8))
        else { return nil }
        return try? PropertyListSerialization.propertyList(from: data[start.lowerBound..<stop.upperBound], format: nil) as? [String: Any]
    }
}
