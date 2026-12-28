import Foundation
import Observation
import VakhterKit

/// A change of the roster that a person reads before the signature.
struct Proposal {
    let roster: Roster? // nil: the roster stays as it is
    let lines: [String]
}

/// The app on an iPhone or iPad, which also changes the roster.
@MainActor @Observable
final class PhoneModel: Model {
    /// The digits that the owner must type, until the gateway knows this app.
    var digits: (gateway: String, text: String)?
    /// Why this device gets no notices, though a computer can send them.
    private(set) var noNotices: String?
    /// The computers that have the push address of this device, since the start.
    @ObservationIgnored private var haveAddress: Set<String> = []
    @ObservationIgnored private var haveNoticeKey: Set<String> = []

    override func startAgain() {
        super.startAgain()
        (digits, haveAddress, haveNoticeKey) = (nil, [], [])
    }

    // MARK: Changes of the roster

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
        let r = try chain.next(knowing: book?.policy?.chain, change)
        return Proposal(roster: r, lines: ChangeText.lines(from: chain.roster, to: r))
    }

    func proposal(renaming a: Roster.Approver, to name: String) throws -> Proposal {
        guard let chain = book?.chain else { throw Failure("This device has no list yet.") }
        let r = try chain.next(knowing: book?.policy?.chain, renaming: a, to: name)
        return Proposal(roster: r, lines: ChangeText.lines(from: chain.roster, to: r))
    }

    func proposal(repairing other: Chain) throws -> Proposal {
        guard let chain = book?.chain else { throw Failure("This device has no list yet.") }
        let r = try chain.repair(with: other, knowing: book?.policy?.chain)
        return Proposal(roster: r, lines: ChangeText.lines(from: chain.roster, to: r))
    }

    private func signed(_ p: Proposal) async throws -> Chain {
        var signed = book?.chain.signed ?? []
        if let r = p.roster {
            signed.append(try await .make(.roster, r, key: myKeys().approve, reason: p.lines.joined(separator: " ")))
        }
        return try Chain(signed)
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

    /// The change that adds a Mac app. It has the name of its computer, so the
    /// same Mac with new keys takes the place of the old one.
    func proposal(adding mac: MacInvite) throws -> Proposal {
        guard let g = book?.roster.gateways.first(where: { $0.key == mac.gateway })
        else { throw Failure("This Mac is not on your list of computers. Run “sudo vakhter setup” there first, and scan that code.") }
        return try proposal {
            $0.approvers.removeAll { $0.name == g.name && $0.kind == .mac }
            $0.approvers.append(.init(name: g.name, kind: .mac, approve: mac.app.approve, read: mac.app.read))
        }
    }

    /// Signs the change that adds a Mac app. It counts only when the gateway of
    /// that Mac took it, for the app there waits for the welcome.
    func addMac(_ mac: MacInvite, _ p: Proposal) async throws {
        guard let g = book?.roster.gateways.first(where: { $0.key == mac.gateway }) else { return }
        let chain = try await signed(p)
        do {
            try await client(of: g).welcome(mac.welcome(chain))
        } catch let e as URLError {
            throw Failure("“\(g.name)” did not answer, so nothing changed. Is Tailscale on, here and there? \(e.localizedDescription)")
        }
        try keep(chain)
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

    // MARK: Notices

    override func answered(_ g: Roster.Gateway, _ answer: PullAnswer, _ client: GatewayClient) async {
        let waits = Set(answer.requests.map(\.nonce))
        await Notices.remove { $0.gateway == g.name && $0.request.map { !waits.contains($0) } ?? false }
        if answer.notices ?? false { giveAddress(to: g, client) }
        if answer.noticeKey ?? false, haveNoticeKey.insert(g.name).inserted {
            do {
                try await client.noticeKey(Notices.key().publicKey)
            } catch {
                haveNoticeKey.remove(g.name) // the next answer tries again
            }
        }
        if digits?.gateway == g.name { digits = nil } // it answers, so it is paired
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
}
