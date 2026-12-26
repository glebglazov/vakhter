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

/// A change of the roster that a person reads before the signature.
struct Proposal {
    let roster: Roster? // nil: the roster stays as it is
    let lines: [String]
}

@MainActor @Observable
final class Model {
    enum Reach: Equatable {
        case connecting, online
        case refused // it does not know this app
        case split(Chain)
        case failed(String)
    }

    private(set) var book: Book?
    private(set) var problem: String?
    private(set) var reach: [String: Reach] = [:]
    private var requests: [String: [AppRequest]] = [:] // by gateway name
    @ObservationIgnored private var keys: Keys?
    /// The digits that the owner must type, until the gateway knows this app.
    var digits: (gateway: String, text: String)?
    let ends = Profile.end
    /// Why this device gets no notices, though a computer can send them.
    private(set) var noNotices: String?
    /// The computers that have the push address of this device, since the start.
    @ObservationIgnored private var haveAddress: Set<String> = []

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
        (book, keys, problem, digits, reach, requests, haveAddress) = (nil, nil, nil, nil, [:], [:], [])
    }

    // MARK: Changes of the roster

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

    func proposal(pairing invite: Invite, myName: String) throws -> Proposal {
        let gateway = Roster.Gateway(name: invite.host.gateway, key: invite.key)
        guard let chain = book?.chain else {
            let me = try myKeys().publicKeys
            let r = Roster(
                version: 1, approvers: [.init(name: myName, kind: .phone, approve: me.approve, read: me.read)], gateways: [gateway])
            try r.check()
            return Proposal(roster: r, lines: ChangeText.lines(from: nil, to: r))
        }
        if chain.roster.gateways.contains(gateway) {
            return Proposal(roster: nil, lines: ["Pair “\(gateway.name)” again. Your list stays as it is."])
        }
        // A false code can carry the name of a computer that you have.
        guard !chain.roster.gateways.contains(where: { $0.name == gateway.name }) else {
            throw Failure("“\(gateway.name)” has another key on your list, so this code can be false. If you installed vakhter there again, take the computer off the list first.")
        }
        return try proposal {
            $0.gateways.removeAll { $0.key == gateway.key } // the computer has a new name
            $0.gateways.append(gateway)
        }
    }

    func proposal(_ change: (inout Roster) -> Void) throws -> Proposal {
        guard let chain = book?.chain else { throw Failure("This device has no list yet.") }
        let r = try chain.next(change)
        return Proposal(roster: r, lines: ChangeText.lines(from: chain.roster, to: r))
    }

    func proposal(repairing other: Chain) throws -> Proposal {
        guard let chain = book?.chain else { throw Failure("This device has no list yet.") }
        let r = try chain.repair(with: other)
        return Proposal(roster: r, lines: ChangeText.lines(from: chain.roster, to: r))
    }

    private func signed(_ p: Proposal) async throws -> Chain {
        var signed = book?.chain.signed ?? []
        if let r = p.roster {
            signed.append(try await .make(.roster, r, key: myKeys().approve, reason: p.lines.joined(separator: " ")))
        }
        return try Chain(signed)
    }

    private func keep(_ chain: Chain, host: Host? = nil) throws {
        var b = try book ?? Book(chain: chain, hosts: [:], me: myKeys().publicKeys)
        b.chain = chain
        if let host { b.hosts[host.gateway] = host }
        try b.save()
        book = b
    }

    /// Answers the invite. Then `digits` has what the owner types at the gateway.
    func pair(_ invite: Invite, _ p: Proposal) async throws {
        let chain = try await signed(p)
        try await invite.answer(with: chain)
        reach[invite.host.gateway] = .connecting
        digits = (invite.host.gateway, chain.newest.hash.digits)
        try keep(chain, host: invite.host)
    }

    /// Signs a change. It counts when one computer took it, and `watch` brings it
    /// to the others. Gives that computer.
    @discardableResult
    func change(_ p: Proposal) async throws -> Roster.Gateway {
        guard let before = book, let read = keys?.read else { throw Failure("This device has no list yet.") }
        let chain = try await signed(p)
        let taker = await withTaskGroup(of: Roster.Gateway?.self) { group in
            for g in before.roster.gateways {
                guard let host = try? before.host(of: g.name) else { continue }
                group.addTask {
                    let ok: Void? = try? await GatewayClient(host: host, key: g.key, read: read).approve(chain.newest.signed)
                    return ok == nil ? nil : g
                }
            }
            for await g in group where g != nil {
                group.cancelAll()
                return g
            }
            return nil
        }
        guard let taker else { throw Failure("No computer took the change, so nothing changed. Is Tailscale on?") }
        try keep(chain)
        return taker
    }

    func addDevice(_ p: Proposal) async throws -> ScanBack {
        let g = try await change(p)
        guard let book else { throw Failure("This device has no list yet.") }
        return ScanBack(host: try book.host(of: g.name), key: g.key, roster: book.chain.newest.hash)
    }

    /// Takes the roster that the other device signed for this one.
    func join(_ back: ScanBack) async throws {
        let keys = try myKeys()
        let answer: PullAnswer
        do {
            answer = try await GatewayClient(host: back.host, key: back.key, read: keys.read).pull(has: nil)
        } catch is Refused {
            throw Failure("“\(back.host.gateway)” does not know this device yet. Scan its code on the other device again.")
        }
        let chain = try Chain(answer.roster ?? [])
        guard chain.versions.contains(where: { $0.hash == back.roster }) else { throw Failure("The computer sent another list than the one on your other device.") }
        let me = keys.publicKeys
        guard chain.roster.approvers.contains(where: { $0.approve == me.approve && $0.read == me.read && $0.kind == .phone })
        else { throw Failure("This device is not on the list.") }
        try keep(chain, host: back.host)
    }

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
                let waits = Set(showing.map(\.nonce))
                await Notices.remove { $0.gateway == g.name && $0.request.map { !waits.contains($0) } ?? false }
                if answer.notices ?? false { giveAddress(to: g, client) }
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

    /// Tells a computer that sends notices where to send them. The person may
    /// think about it for long, so the watch does not wait.
    private func giveAddress(to g: Roster.Gateway, _ client: GatewayClient) {
        guard haveAddress.insert(g.name).inserted else { return }
        Task {
            do {
                try await client.push(Notices.address())
                noNotices = nil
            } catch {
                haveAddress.remove(g.name) // the next answer tries again
                noNotices = error.localizedDescription
            }
        }
    }

    /// Brings the roster here and at the gateway together. False: wait before the
    /// next call, for the gateway would answer it at once.
    private func meet(_ theirs: [Signed], _ client: GatewayClient, _ g: Roster.Gateway) async throws -> Bool {
        if digits?.gateway == g.name { digits = nil } // it answers, so it is paired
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
