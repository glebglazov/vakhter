#if os(macOS)
import Foundation
import Network

/// The control socket of the vakhter on this Mac. The Mac app calls its own
/// gateway here, so it works with Tailscale off.
public struct ControlSocket: Sendable {
    let path: String

    public init(path: String = "/Library/Application Support/vakhter/run/vakhter.sock") { self.path = path }

    /// What the app needs to know about its own gateway.
    public struct Status: Decodable, Sendable {
        public let name: String?
        public let gatewayKey: GatewayKey
        /// Where the other apps reach it.
        public let page: Host?
        public let roster: Roster?

        public struct Roster: Decodable, Sendable { public let listed: Bool }

        enum CodingKeys: String, CodingKey {
            case name, roster
            case gatewayKey = "gateway_key"
            case page = "page_address"
        }
    }

    public func status() async throws -> Status {
        guard let result = try await send(Data(#"{"op":"status"}"#.utf8)).result else { throw Failure("vakhter gave no status.") }
        return try JSONDecoder().decode(Status.self, from: result)
    }

    /// Carries the calls of an app in place of HTTPS. The gateway key signs each
    /// answer, as it does there.
    public var transport: Transport {
        { url, body in
            let reply = try await send(Data(#"{"op":"app.call","args":{"route":"\#(url.path)","call":"#.utf8) + body + Data("}}".utf8))
            if reply.error == "refused" { return (403, Data()) }
            if let error = reply.error {
                throw error.hasPrefix("unknown operation") ? Failure("This Mac has an old vakhter. Update it first.") : Failure(error, isSaid: true)
            }
            return (200, reply.result ?? Data())
        }
    }

    /// Sends one line and gives the line that comes back. An end of the task
    /// closes the connection, and the gateway then stops too.
    private func send(_ line: Data) async throws -> (result: Data?, error: String?) {
        try Task.checkCancellation()
        let connection = NWConnection(to: .unix(path: path), using: .tcp)
        let states = AsyncStream { s in connection.stateUpdateHandler = { s.yield($0) } }
        defer { connection.cancel() }
        let answer: Data = try await withTaskCancellationHandler {
            connection.start(queue: .global())
            opening: for await state in states {
                switch state {
                case .ready: break opening
                case .waiting, .failed: throw Failure("vakhter does not run on this Mac.")
                case .cancelled: throw CancellationError()
                default: continue
                }
            }
            connection.send(content: line + Data("\n".utf8), completion: .idempotent)
            var got = Data()
            while got.last != UInt8(ascii: "\n") { got += try await receive(connection) }
            return got
        } onCancel: {
            connection.cancel()
        }
        guard let reply = try JSONSerialization.jsonObject(with: answer) as? [String: Any]
        else { throw Failure("vakhter gave an answer that the app cannot read.") }
        let result = try reply["result"].map { try JSONSerialization.data(withJSONObject: $0, options: .fragmentsAllowed) }
        return (result, reply["error"] as? String)
    }

    private func receive(_ connection: NWConnection) async throws -> Data {
        try await withCheckedThrowingContinuation { done in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { data, _, _, _ in
                if let data, !data.isEmpty { done.resume(returning: data) }
                else { done.resume(throwing: Failure("vakhter on this Mac closed the connection.")) }
            }
        }
    }
}
#endif
