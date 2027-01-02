import Foundation
import Testing
@testable import VakhterKit

/// A socket that takes one line, keeps it and gives one line back.
private final class OneAnswer: @unchecked Sendable {
    let path = "/tmp/vk\(UInt32.random(in: 0...UInt32.max)).sock"
    private let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    private(set) var got = ""
    private(set) var closed = false

    init(_ answer: String?) {
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        _ = withUnsafeMutableBytes(of: &a.sun_path) { p in path.utf8CString.withUnsafeBytes { p.copyMemory(from: $0) } }
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        listen(fd, 1)
        Thread.detachNewThread { [self] in
            let c = accept(fd, nil, nil)
            var buffer = [UInt8](repeating: 0, count: 65536)
            while !got.hasSuffix("\n") {
                let n = read(c, &buffer, buffer.count)
                if n <= 0 { break }
                got += String(decoding: buffer[..<n], as: UTF8.self)
            }
            if let answer { _ = (answer + "\n").withCString { write(c, $0, strlen($0)) } }
            while read(c, &buffer, buffer.count) > 0 {}
            close(c)
            unlink(path)
            closed = true
        }
    }
}

@Suite struct SocketTests {
    let url = URL(string: "https://laptop:7843/app/pull")!

    @Test func theStatusNamesTheGateway() async throws {
        let key = try gateway("laptop").key
        let s = OneAnswer(#"{"result":{"name":"laptop","gateway_key":"\#(key)","page_address":"laptop.example.ts.net:7843","roster":{"version":3,"listed":true}}}"#)
        let status = try await ControlSocket(path: s.path).status()
        #expect(status.gatewayKey == key && status.page?.gateway == "laptop" && status.roster?.listed == true)
        #expect(s.got == "{\"op\":\"status\"}\n")
    }

    @Test func aCallKeepsItsRouteAndItsBytes() async throws {
        let s = OneAnswer(#"{"result":{"payload":"e30=","sig":"AA=="}}"#)
        let (status, data) = try await ControlSocket(path: s.path).transport(url, Data(#"{"by":"x"}"#.utf8))
        #expect(status == 200)
        #expect(try JSONDecoder().decode(GatewaySigned.self, from: data).payload == Data("{}".utf8))
        #expect(s.got == #"{"op":"app.call","args":{"route":"/app/pull","call":{"by":"x"}}}"# + "\n")
    }

    @Test func aRefusalAndAnOldGatewayAreNotTheSame() async throws {
        let refused = OneAnswer(#"{"error":"refused"}"#)
        #expect(try await ControlSocket(path: refused.path).transport(url, Data("{}".utf8)).0 == 403)
        let old = OneAnswer(#"{"error":"unknown operation \"app.call\""}"#)
        await #expect(throws: Failure("This Mac has an old vakhter. Update it first.")) { try await ControlSocket(path: old.path).transport(url, Data("{}".utf8)) }
        let other = OneAnswer(#"{"error":"Run this there."}"#)
        await #expect(throws: Failure("Run this there.", isSaid: true)) { try await ControlSocket(path: other.path).transport(url, Data("{}".utf8)) }
        await #expect(throws: Failure("vakhter does not run on this Mac.")) { try await ControlSocket(path: "/tmp/no.sock").status() }
    }

    @Test func theEndOfATaskClosesTheConnection() async throws {
        let s = OneAnswer(nil)
        let call = Task { try await ControlSocket(path: s.path).transport(url, Data("{}".utf8)) }
        while s.got.isEmpty { try await Task.sleep(for: .milliseconds(5)) }
        call.cancel()
        await #expect(throws: (any Error).self) { try await call.value }
        for _ in 0..<600 where !s.closed { try await Task.sleep(for: .milliseconds(5)) }
        #expect(s.closed)
    }
}
