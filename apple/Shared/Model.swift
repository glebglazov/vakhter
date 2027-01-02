import Foundation
import LocalAuthentication
import Observation
import VakhterKit

/// Foundation has a Host of its own on a Mac.
typealias Host = VakhterKit.Host

/// What this device keeps: the roster, the policy and where the gateways are. It
/// holds no secret; the keys are in the Secure Enclave.
struct Book {
    var chain: Chain
    /// The newest policy version that a gateway took. An approval here does not
    /// change it, for a gateway can still refuse that one.
    var policy: SharedPolicy?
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
        var policy: [Signed]? // nil in the file of an older app
        var policyFiles: PolicyFiles?
    }

    static func load() throws -> Book? {
        guard let data = try BookStore.read() else { return nil }
        let f = try JSONDecoder().decode(File.self, from: data)
        let policy = try SharedPolicy(PolicyChain(f.policy ?? []), f.policyFiles ?? [:])
        return Book(chain: try Chain(f.roster), policy: policy, hosts: f.hosts, me: AppInvite(approve: f.approve, read: f.read))
    }

    func save() throws {
        try BookStore.write(JSONEncoder().encode(File(
            roster: chain.signed, hosts: hosts, approve: me.approve, read: me.read,
            policy: policy?.chain.signed, policyFiles: policy?.files)))
    }
}

struct Keys {
    let approve: any SigningKey
    let read: any SigningKey

    var publicKeys: AppInvite { AppInvite(approve: approve.publicKey, read: read.publicKey) }
}

/// A request with the gateway that asks it.
struct Waiting: Identifiable, Hashable {
    let gateway: Roster.Gateway
    let request: AppRequest
    var id: String { "\(gateway.key) \(request.nonce)" }
}

/// What the owner read of a request in the words of the app, and signs.
enum Change: Hashable {
    case policy(PolicyChange)
    case release(ReleaseChange)
    case send(SendChange)
    case batch(BatchChange)

    /// The policy change in it, alone or in a batch.
    var policy: PolicyChange? {
        switch self {
        case .policy(let c): c
        case .batch(let c): c.policy
        case .release, .send: nil
        }
    }

    /// Only an iPhone or iPad approves a program for each computer.
    var hasRelease: Bool {
        switch self {
        case .release: true
        case .batch(let c): c.release != nil
        case .policy, .send: false
        }
    }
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
    private var requests: [String: [AppRequest]] = [:] { didSet { dropAtEnd() } } // by gateway name
    @ObservationIgnored private var nextEnd: Task<Void, Never>?
    private var policies: [String: GatewayPolicy] = [:] // by gateway name
    private var programs: [String: ProgramState] = [:] // by gateway name
    private var cas: [String: CAState] = [:] // by gateway name
    private var accesses: [String: Result<[Access], any Error>] = [:] // by gateway name
    /// By gateway: the newest version that this app brought there.
    @ObservationIgnored private var brought: [String: Hash] = [:]
    @ObservationIgnored private var changes: [String: PolicyChange] = [:] // see change(for:)
    @ObservationIgnored private(set) var keys: Keys?
    let ends = Profile.end

    init() {
        do {
            book = try Book.load()
            guard let book else { return }
            guard let approve = try EnclaveKey(existing: .approve), let read = try EnclaveKey(existing: .read) else {
                problem = keysGone
                return
            }
            let keys = Keys(approve: approve, read: read)
            guard keys.publicKeys == book.me else { throw Failure("The keys of this device are not the keys on its list.") }
            self.keys = keys
        } catch {
            problem = "The app cannot read its data: \(error.localizedDescription)"
        }
    }

    var keysGone: String {
        "Its keys are gone. This happens when you change \(Self.biometry) or restore a backup. Take this device off the list on another iPhone or iPad, and add it again. If you have no other one, run “sudo vakhter reset” on each computer."
    }

    var waiting: [Waiting] {
        (book?.roster.gateways ?? []).flatMap { g in (requests[g.name] ?? []).waiting(at: .now).map { Waiting(gateway: g, request: $0) } }
            .sorted { $0.request.expires < $1.request.expires }
    }

    /// Takes a request off the list at its end. `waiting` leaves it out by itself, but
    /// a view draws again only when the model changes. After a time in the background
    /// this runs at once.
    private func dropAtEnd() {
        nextEnd?.cancel()
        guard let end = requests.values.joined().map(\.ends).min() else { return }
        nextEnd = Task {
            try? await Task.sleep(for: .seconds(end.timeIntervalSinceNow))
            if !Task.isCancelled { requests = requests.mapValues { $0.waiting(at: .now) } }
        }
    }

    static var biometry: String {
        let c = LAContext()
        _ = c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return c.biometryType == .touchID ? "Touch ID" : "Face ID"
    }

    func startAgain() {
        BookStore.delete()
        (book, keys, problem, reach, requests) = (nil, nil, nil, [:], [:])
        (policies, brought, changes, accesses, programs, cas) = ([:], [:], [:], [:], [:], [:])
        (checked, lastStates) = ([:], [:])
    }

    /// The keys of this device. A device that is on no roster makes new ones, so
    /// keys that a deleted app left behind never count again.
    func myKeys() throws -> Keys {
        if let keys { return keys }
        let new = try makeKeys()
        keys = new
        return new
    }

    func makeKeys() throws -> Keys {
        var error: NSError?
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        else { throw Failure("Turn on \(Self.biometry) and a passcode in Settings first. \(error?.localizedDescription ?? "")") }
        return Keys(approve: try EnclaveKey(new: .approve), read: try EnclaveKey(new: .read))
    }

    /// How this app calls a gateway.
    func client(of g: Roster.Gateway) throws -> GatewayClient {
        guard let book, let read = keys?.read else { throw Failure("This device has no list yet.") }
        return GatewayClient(host: try book.host(of: g.name), key: g.key, read: read)
    }

    func keep(_ chain: Chain, host: Host? = nil) throws {
        var b = try book ?? Book(chain: chain, policy: nil, hosts: [:], me: myKeys().publicKeys)
        b.chain = chain
        if let host { b.hosts[host.gateway] = host }
        try b.save()
        book = b
    }

    /// A gateway answered a pull of this app.
    func answered(_ g: Roster.Gateway, _ answer: PullAnswer, _ client: GatewayClient) async {}

    // MARK: Requests

    /// `change` is what the owner read, when the app has its own words for it. `key` is
    /// another form of the approve key, for example one that asks in a view.
    func approve(_ w: Waiting, _ change: Change?, key: (any SigningKey)? = nil) async throws {
        guard let keys else { return }
        let key = key ?? keys.approve, client = try client(of: w.gateway)
        switch change {
        case .policy(let c): try await client.approve(c, with: caChange(for: w, c), nonce: w.request.nonce, key: key)
        case .release(let c): try await client.approve(c, nonce: w.request.nonce, key: key)
        case .send(let c): try await client.approve(c, nonce: w.request.nonce, key: key)
        case .batch(let c):
            let cas = try c.policy.flatMap { try caChange(for: w, $0) }
            try await client.approve(c, with: cas, gateway: w.gateway.key, nonce: w.request.nonce, key: key)
        case nil:
            guard !w.request.isChange else { throw Failure("The app has no text of this change.") }
            let r = Request(gateway: w.gateway.key, w.request)
            try await client.approve(Signed.make(.request, r, key: key, reason: "Approve the request of \(w.gateway.name)"))
        }
        requests[w.gateway.name]?.removeAll { $0.nonce == w.request.nonce }
    }

    // MARK: The gateway CAs

    /// The root of this device, as the gateways have it. nil: none.
    var root: Root? {
        guard let book else { return nil }
        return Root.find(cas.values.flatMap { $0.roots ?? [] }, of: book.me.approve)
    }

    /// The CAs that a policy change needs, which the same touch signs; nil: none.
    func caChange(for w: Waiting, _ c: PolicyChange) throws -> CAChange? {
        guard let needs = w.request.policyOffer?.cas, !needs.isEmpty else { return nil }
        return try caChange(needs, c.files)
    }

    /// The CAs that the gateways need for the policy that runs, and the root of this
    /// device when it has none; nil: nothing is left to sign. A gateway whose policy
    /// is not the one here asks again when it is.
    func caChange() throws -> CAChange? {
        guard let book, !cas.isEmpty else { return nil }
        let needs = book.roster.gateways.filter { policy(of: $0) == .same }.flatMap { cas[$0.name]?.needs ?? [] }
        return needs.isEmpty && root != nil ? nil : try caChange(needs, [:])
    }

    private func caChange(_ needs: [CANeed], _ files: PolicyFiles) throws -> CAChange {
        guard let book else { throw Failure("This device has no list yet.") }
        return try CAChange(
            needs, roots: cas.values.flatMap { $0.roots ?? [] }, texts: [files, book.policy?.files ?? [:]], roster: book.roster, key: book.me.approve)
    }

    func approve(_ c: CAChange) async throws {
        guard let keys else { return }
        try await GatewayClient.approve(c, key: keys.approve, at: online.filter { cas[$0.name] != nil }.map(client(of:)))
    }

    // MARK: Open accesses

    struct Open: Identifiable {
        let gateway: Roster.Gateway
        let access: Access
        var id: String { "\(gateway.key) \(access.id)" }
    }

    /// The approvals that still let calls through, the newest first.
    var open: [Open] {
        online.flatMap { g in ((try? accesses[g.name]?.get()) ?? []).map { Open(gateway: g, access: $0) } }
            .sorted { ($0.access.since, $0.id) > ($1.access.since, $1.id) }
    }

    /// Why the list of a gateway that answers is missing.
    var openProblems: [(gateway: String, why: String)] {
        online.compactMap { g in
            if case .failure(let e) = accesses[g.name] { (g.name, e.localizedDescription) } else { nil }
        }
    }

    private var online: [Roster.Gateway] { (book?.roster.gateways ?? []).filter { reach[$0.name] == .online } }

    /// Changes when the open accesses can be others than before.
    var openTag: [String] { waiting.map(\.id) + online.map(\.name) }

    /// Reads them again and again, for a command or a session can end at any time.
    func watchOpen() async {
        while !Task.isCancelled {
            await withTaskGroup(of: Void.self) { group in
                for g in online { group.addTask { await self.loadOpen(g) } }
            }
            try? await Task.sleep(for: .seconds(15))
        }
    }

    private func loadOpen(_ g: Roster.Gateway) async {
        let answer: Result<[Access], any Error>
        do { answer = .success(try await client(of: g).openAccesses()) } catch { answer = .failure(error) }
        if !Task.isCancelled { accesses[g.name] = answer }
    }

    func close(_ o: Open) async throws {
        accesses[o.gateway.name] = .success(try await client(of: o.gateway).close(o.access))
    }

    // MARK: The programs

    /// What each gateway runs, as it said last; nil: it has an old vakhter, or did
    /// not answer yet.
    func program(of g: Roster.Gateway) -> ProgramState? { programs[g.name] }

    var newestProgram: Int64 { programs.values.compactMap(\.time).max() ?? 0 }

    // MARK: The state of each computer

    enum Status {
        /// `warning` is what this app sees by itself, so a computer cannot hide it by a slow answer or a refusal.
        case checking(warning: Finding?)
        case known(ComputerStatus)
        /// It gives no status.
        case unknown(String, warning: Finding?)
    }

    private struct Checked {
        let state: Result<ComputerState, any Error>
        let at: Date
    }

    /// By gateway name; none while the computer does not answer, so an old answer never
    /// shows as a good one.
    private var checked: [String: Checked] = [:]
    /// By gateway name: the last good answer, also when the computer is off now.
    private(set) var lastStates: [String: (state: ComputerState, at: Date)] = [:]

    /// What is on its way arrives in seconds, so the list asks for it sooner.
    private static func checkEach(_ status: Status?) -> TimeInterval {
        if case .known(let s) = status, s.findings.contains(where: \.settles) { 5 } else { 60 }
    }

    /// How each computer that answers is, next to the others.
    var statuses: [String: Status] {
        guard let book else { return [:] }
        var out: [String: Status] = [:], known: [(gateway: Roster.Gateway, state: ComputerState)] = []
        for g in online {
            switch checked[g.name]?.state {
            case nil: out[g.name] = .checking(warning: policyFinding(g))
            case .success(let s): known.append((g, s))
            case .failure(let e): out[g.name] = .unknown(e.localizedDescription, warning: policyFinding(g))
            }
        }
        let all = ComputerStatus.compare(
            known.map(\.state), names: book.roster.gateways.map(\.name), roster: book.roster.version, policy: book.policy?.newest.number ?? 0)
        for (k, status) in zip(known, all) {
            out[k.gateway.name] = .known(ComputerStatus((policyFinding(k.gateway).map { [$0] } ?? []) + status.findings))
        }
        return out
    }

    private func policyFinding(_ g: Roster.Gateway) -> Finding? {
        switch policy(of: g) {
        case .stray, .failed: .needs("Its policy does not fit the policy of this device.").about(.policy)
        default: nil
        }
    }

    /// The time of the oldest answer that `statuses` uses.
    var checkedAt: Date? { online.compactMap { checked[$0.name]?.at }.min() }

    /// What one opening of the list asked so far.
    @MainActor private final class Watch {
        var asking: Set<String> = []
        var compared: Set<String> = []
        var failed: [String: Int] = [:] // since its last answer
        var changed: Set<String> = [] // ask these now

        /// The owner opened the list, so the first ask compares the secrets. Some tries
        /// more are for a bad network; then it is a timer, and a timer compares nothing.
        func compare(_ name: String) -> SecretsCompare { compared.contains(name) || failed[name, default: 0] >= 3 ? .no : .recent }
    }

    /// Asks each computer again and again while the list shows. Each one on its own,
    /// so a slow computer does not hold up the others.
    func watchStates() async {
        checked = [:] // what the last opening showed is old
        let watch = Watch()
        var requests = waiting.map(\.id)
        await withDiscardingTaskGroup { group in
            while !Task.isCancelled {
                let now = waiting.map(\.id)
                if now != requests { watch.changed.formUnion(online.map(\.name)) } // what the owner approved can be done there
                requests = now
                let shown = statuses
                for g in online where !watch.asking.contains(g.name) {
                    if !watch.changed.contains(g.name), let c = checked[g.name], Date.now.timeIntervalSince(c.at) < Self.checkEach(shown[g.name]) { continue }
                    watch.asking.insert(g.name)
                    watch.changed.remove(g.name)
                    group.addTask { await self.ask(g, for: watch) }
                }
                try? await Task.sleep(for: .seconds(3))
            }
        }
    }

    private func ask(_ g: Roster.Gateway, for watch: Watch) async {
        let compare = watch.compare(g.name)
        if await check(g, compare: compare) {
            watch.failed[g.name] = nil // it answers again, so the next ask can compare
            if compare != .no { watch.compared.insert(g.name) }
        } else {
            watch.failed[g.name, default: 0] += 1
        }
        watch.asking.remove(g.name)
    }

    /// Asks each computer now, and each one compares its secrets again.
    func checkNow() async {
        await withTaskGroup(of: Void.self) { group in
            for g in online { group.addTask { _ = await self.check(g, compare: .now) } }
        }
    }

    private func check(_ g: Roster.Gateway, compare: SecretsCompare) async -> Bool {
        do {
            var state = try await client(of: g).state(compare: compare)
            if Task.isCancelled || reach[g.name] != .online { return false }
            state = state.keepingCompare(of: lastStates[g.name]?.state, asked: compare)
            lastStates[g.name] = (state, .now)
            checked[g.name] = Checked(state: .success(state), at: .now)
            return true
        } catch {
            if !Task.isCancelled, reach[g.name] == .online { checked[g.name] = Checked(state: .failure(error), at: .now) }
            return false
        }
    }

    // MARK: The policy

    /// How the policy of a gateway fits the one of this app.
    enum PolicyReach: Equatable {
        case unsigned // it has no version from an app
        case same
        case behind(UInt64)
        case stray(SharedPolicy) // a version that does not come before or after the one here
        case failed(String)
    }

    func policy(of g: Roster.Gateway) -> PolicyReach? {
        guard let p = policies[g.name] else { return nil }
        do {
            guard let theirs = try p.shared() else { return .unsigned }
            guard let mine = book?.policy, mine.chain.knows(theirs.newest.hash) else { return .stray(theirs) }
            return mine.newest.hash == theirs.newest.hash ? .same : .behind(theirs.newest.number)
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// What runs only on this gateway, as lines of a diff.
    func local(_ g: Roster.Gateway) -> [String] { policies[g.name]?.local ?? [] }

    /// A device that is or was on the list signed the policy. A computer that was
    /// taken over can show a version that it made itself.
    func isOurs(_ p: SharedPolicy) -> Bool {
        book?.chain.versions.contains { v in v.roster.approvers.contains { p.newest.isSigned(by: $0) } } ?? false
    }

    /// The gateways whose policy the next version repairs, with the policy that
    /// they run. A version names two at most, so more take more repairs. A version
    /// of a stranger is repaired only by the button that says so.
    private func stray(first: Roster.Gateway? = nil) -> SharedPolicy? {
        let all = (first.map { [$0] } ?? []) + (book?.roster.gateways ?? [])
        for g in all { if case .stray(let p) = policy(of: g), book?.policy == nil || isOurs(p) { return p } }
        return nil
    }

    private var renames: [Rename] { book.map { Rename.all(in: $0.chain) } ?? [] }

    /// What the owner signs for the request, when it is no call of a command.
    func change(for w: Waiting) throws -> Change? {
        if let b = w.request.batch {
            return .batch(try BatchChange(b, release: b.release.map(ReleaseChange.init), policy: policyChange(for: w), send: b.send.map(sendChange)))
        }
        if let offer = w.request.release { return .release(try ReleaseChange(offer)) }
        if let send = w.request.send { return .send(try sendChange(send)) }
        return try policyChange(for: w).map(Change.policy)
    }

    private func sendChange(_ send: Send) throws -> SendChange {
        guard let book else { throw Failure("This device has no list yet.") }
        return try SendChange(send, roster: book.roster)
    }

    /// The policy version that approves the request, with the text that the owner
    /// reads. A view asks for it each time that it draws, and the text of a large
    /// file takes long, so the model keeps the last ones.
    private func policyChange(for w: Waiting) throws -> PolicyChange? {
        guard let offer = w.request.policyOffer else { return nil }
        let mine = book?.policy, other = stray(first: w.gateway)
        let id = [w.id, mine?.newest.hash.description ?? "", other?.newest.hash.description ?? "",
                  book?.chain.newest.hash.description ?? ""].joined(separator: " ")
        if let known = changes[id] { return known }
        let c = try PolicyChange(offer.files, after: mine, and: other, runs: policies.values.map(\.runs).max() ?? 0, renames: renames)
        if changes.count > 8 { changes = [:] }
        changes[id] = c
        return c
    }

    /// The version that repairs the gateways that run `other`.
    func repair(_ other: SharedPolicy) throws -> PolicyChange {
        try PolicyChange(repairing: other, with: book?.policy, renames: renames)
    }

    /// Signs a repair, and gives it to the gateways that it repairs. They bring it
    /// to the others.
    func approve(repairing other: SharedPolicy, _ c: PolicyChange, key: (any SigningKey)? = nil) async throws {
        guard let book, let keys else { return }
        for g in book.roster.gateways where policy(of: g) == .stray(other) {
            return try await client(of: g).approve(c, nonce: nil, key: key ?? keys.approve)
        }
        throw Failure("No computer needs this repair any more.")
    }

    /// Takes a newer version that a gateway has, and brings the newest one to a
    /// gateway that is behind. The gateways also do that by themselves, but only
    /// while they reach each other.
    private func settlePolicy(_ g: Roster.Gateway, _ client: GatewayClient) async {
        guard var b = book else { return }
        for p in policies.values {
            guard let theirs = try? p.shared() else { continue }
            var chain = b.policy?.chain ?? PolicyChain()
            // A version that it cannot take shows as stray.
            guard (try? chain.take(theirs.chain.signed, b.roster)) == true,
                  let next = try? SharedPolicy(chain, theirs.files) else { continue }
            b.policy = next
        }
        if b.policy != book?.policy {
            do { try b.save() } catch { return }
            book = b
        }
        guard let mine = b.policy, brought[g.name] != mine.newest.hash else { return }
        switch policy(of: g) {
        case .behind, .unsigned:
            brought[g.name] = mine.newest.hash
            do { try await client.bring(mine) } catch is URLError { brought[g.name] = nil } catch {
                // It refuses, so the list still shows it behind.
            }
        default: break
        }
    }

    // MARK: The watch

    /// Keeps one open call to each gateway until the task ends.
    func watch() async {
        guard let book else { return }
        brought = [:]
        policies = policies.filter { p in book.roster.gateways.contains { $0.name == p.key } }
        programs = programs.filter { p in book.roster.gateways.contains { $0.name == p.key } }
        cas = cas.filter { c in book.roster.gateways.contains { $0.name == c.key } }
        checked = checked.filter { c in book.roster.gateways.contains { $0.name == c.key } }
        lastStates = lastStates.filter { s in book.roster.gateways.contains { $0.name == s.key } }
        requests = requests.filter { r in book.roster.gateways.contains { $0.name == r.key } }
        await withTaskGroup(of: Void.self) { group in
            for g in book.roster.gateways { group.addTask { await self.watch(g) } }
        }
    }

    private func watch(_ g: Roster.Gateway) async {
        var showing = Shown() // a new watch shows all again
        while !Task.isCancelled {
            guard let book else { return }
            do {
                let client = try client(of: g)
                // A gateway answers at once when the app says that it has nothing. So
                // the first call shows quickly if the gateway is there.
                let has = reach[g.name] == .online ? book.chain.newest.hash : nil
                let answer = try await client.pull(has: has, policy: policies[g.name]?.tag, showing: showing, ends: ends)
                if Task.isCancelled { return }
                showing = Shown(answer, after: showing)
                cas[g.name] = showing.cas
                if let p = answer.policy { policies[g.name] = p }
                programs[g.name] = answer.program
                requests[g.name] = answer.requests
                await answered(g, answer, client)
                let met = try await meet(answer.roster ?? [], client, g)
                await settlePolicy(g, client)
                if met { continue }
            } catch is Refused {
                if Task.isCancelled { return }
                (reach[g.name], requests[g.name], checked[g.name], showing) = (.refused, [], nil, Shown())
            } catch {
                if Task.isCancelled { return }
                (reach[g.name], requests[g.name], checked[g.name], showing) = (.failed(error.localizedDescription), [], nil, Shown())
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

/// What Apple gave this build of the app: the provisioning profile in it, or a
/// place in TestFlight. When that ends, Apple stops the app.
enum Profile {
    static let warning: TimeInterval = 30 * 24 * 3600

    static let testFlightEnd = VakhterKit.testFlightEnd(Bundle.main.object(forInfoDictionaryKey: "TestFlightEnds") as? String)

    /// nil in a simulator, which needs no profile.
    static let end = testFlightEnd ?? read()?["ExpirationDate"] as? Date

    /// What the owner does before the end.
    static let renewal = testFlightEnd == nil ? "Install it again before that day." : "Upload a new version to TestFlight before that day."

    /// Xcode installed the app, and not TestFlight. Apple then delivers its
    /// notices through another server.
    static let development = (read()?["Entitlements"] as? [String: Any])?["aps-environment"] as? String == "development"

    private static func read() -> [String: Any]? {
        #if os(macOS)
        let url = Bundle.main.bundleURL.appending(path: "Contents/embedded.provisionprofile")
        #else
        let url = Bundle.main.bundleURL.appending(path: "embedded.mobileprovision")
        #endif
        guard let data = try? Data(contentsOf: url),
              // The property list is in clear text in a signed envelope.
              let start = data.range(of: Data("<?xml".utf8)), let stop = data.range(of: Data("</plist>".utf8))
        else { return nil }
        return try? PropertyListSerialization.propertyList(from: data[start.lowerBound..<stop.upperBound], format: nil) as? [String: Any]
    }
}
