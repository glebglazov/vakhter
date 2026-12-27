import AppKit
import LocalAuthentication
import Observation
import ServiceManagement
import VakhterKit

/// The app on a Mac. It approves the requests and the policy of every gateway, and it cannot
/// change the roster.
@MainActor @Observable
final class MacModel: Model {
    #if SANDBOX
    private static let socket = Sandbox.socket
    private static let outside = Sandbox.transport
    #else
    private static let socket = ControlSocket()
    private static let outside = network
    #endif

    /// How far this Mac is on its way to the roster.
    enum Joining {
        case looking
        case unpaired // its gateway is on no roster
        case code(MacInvite)
        case failed(String)
    }

    private(set) var joining = Joining.looking
    @ObservationIgnored private var watching: Task<Void, Never>?
    @ObservationIgnored private lazy var panel = RequestPanel(model: self)

    /// Starts what runs with no window.
    func start() {
        showRequests()
        watchAgain()
        // After a sleep the open calls are dead, and the app would notice it late.
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.watchAgain() }
        }
    }

    override var keysGone: String {
        "The keys of this app are gone. This happens when you change the fingers of Touch ID. Start again, and scan the new code with your iPhone."
    }

    override func startAgain() {
        super.startAgain()
        joining = .looking
        watchAgain()
    }

    override func keep(_ chain: Chain, host: Host? = nil) throws {
        try super.keep(chain, host: host)
        watchAgain()
    }

    private func watchAgain() {
        watching?.cancel()
        watching = Task { await watch() }
    }

    /// The only address in the book is the one of this Mac: the app got it from
    /// its own gateway.
    func isHere(_ g: Roster.Gateway) -> Bool { book?.hosts[g.name] != nil }

    override func client(of g: Roster.Gateway) throws -> GatewayClient {
        guard let book, let read = keys?.read else { throw Failure("This Mac has no list yet.") }
        return GatewayClient(
            host: try book.host(of: g.name), key: g.key, read: read, transport: isHere(g) ? Self.socket.transport : Self.outside)
    }

    #if SANDBOX
    override func makeKeys() throws -> Keys { Keys(approve: try SandboxKey(), read: try SandboxKey()) }
    #endif

    // MARK: Joining

    /// Shows the code, and waits until the phone that scanned it put this Mac on
    /// the roster. The audit log has a line for each status, so the app asks for
    /// it only to make the code; its pulls leave no line.
    func join() async {
        while book == nil, problem == nil, !Task.isCancelled {
            do {
                if let (invite, client) = try await makeCode() {
                    joining = .code(invite)
                    try await waitForWelcome(invite, client)
                } else {
                    joining = .unpaired
                }
            } catch {
                if Task.isCancelled { return }
                joining = .failed(error.localizedDescription)
            }
            try? await Task.sleep(for: .seconds(5))
        }
    }

    private func makeCode() async throws -> (MacInvite, GatewayClient)? {
        let status = try await Self.socket.status()
        guard let roster = status.roster, roster.listed else { return nil }
        guard let page = status.page else { throw Failure("This Mac has an old vakhter. Update it first.") }
        let keys = try myKeys()
        return (MacInvite(app: keys.publicKeys, gateway: status.gatewayKey),
                GatewayClient(host: page, key: status.gatewayKey, read: keys.read, transport: Self.socket.transport))
    }

    private func waitForWelcome(_ invite: MacInvite, _ client: GatewayClient) async throws {
        while !Task.isCancelled {
            do {
                if let welcome = try await client.pull(has: nil).welcome {
                    try keep(invite.open(welcome), host: client.host)
                    #if !SANDBOX
                    try? SMAppService.mainApp.register()
                    #endif
                    return
                }
            } catch is Refused {} // nobody scanned the code yet
            try await Task.sleep(for: .seconds(1))
        }
    }

    // MARK: Requests

    /// Puts each new request in front of the owner. A request that ends, here or
    /// on a phone, goes away by itself.
    private func showRequests() {
        withObservationTracking {
            panel.show(waiting.map(\.id))
        } onChange: { [weak self] in
            Task { @MainActor in self?.showRequests() }
        }
    }

    /// The Mac has one sensor, so one view at a time listens on it.
    @ObservationIgnored var sensorIsTaken = false

    /// The approve key, for one signature. A view that is paired with `context`
    /// shows the sensor, and macOS opens no window of its own.
    func approveKey(asking context: LAContext) throws -> any SigningKey {
        guard let key = keys?.approve else { throw Failure("This Mac has no list yet.") }
        return (key as? EnclaveKey)?.asking(in: context) ?? key
    }

    /// Puts the panel in front, with this request, or with the one it had.
    func openRequests(_ id: String? = nil) { panel.open(id) }
}
