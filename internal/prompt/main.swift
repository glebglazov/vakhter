// The prompt program: the only code that holds the Touch ID key and shows its
// dialog. The gateway sends it the text and the one-time nonce of each
// operation over the control socket, and it signs that text and nonce after a
// fingerprint. It takes no text, no nonce and no socket path from anywhere
// else: the production build reads no arguments and no environment.
import Foundation
import CryptoKit
import LocalAuthentication
import CoreGraphics
import Security

// MARK: configuration

#if VK_TEST
// The test build only: a software key and no dialog, so that a test can run
// the whole protocol with no fingerprint. The production build has none of this.
var testKeyPath: String? = nil
var testSoftKey = false
var testLockFile: String? = nil
var testSignDelayMs = 0
var testSocket: String? = nil
var args = Array(CommandLine.arguments.dropFirst())
while args.count >= 1 {
    let a = args.removeFirst()
    switch a {
    case "--soft-key": testSoftKey = true
    case "--key": testKeyPath = args.removeFirst()
    case "--lock-file": testLockFile = args.removeFirst()
    case "--sign-delay-ms": testSignDelayMs = Int(args.removeFirst()) ?? 0
    case "--socket": testSocket = args.removeFirst()
    default: break
    }
}
#endif

func homeDirectory() -> String {
    if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir { return String(cString: dir) }
    return NSHomeDirectory()
}

func keyPath() -> String {
    #if VK_TEST
    if let p = testKeyPath { return p }
    #endif
    return homeDirectory() + "/Library/Application Support/vakhter/touchid-key.bin"
}

func socketPath() -> String {
    #if VK_TEST
    if let p = testSocket { return p }
    #endif
    return gatewaySocketPath // config.swift, written by setup
}

func log(_ message: String) {
    FileHandle.standardError.write(Data(("vakhter-prompt: " + message + "\n").utf8))
}

// MARK: the lock state

// isLocked says whether the Mac shows no dialog now: the screen is locked, or
// this session is not the one on the console. Both are read from the session
// dictionary, and both change within 2 seconds of the event.
func isLocked() -> Bool {
    #if VK_TEST
    if let f = testLockFile { return FileManager.default.fileExists(atPath: f) }
    #endif
    guard let d = CGSessionCopyCurrentDictionary() as? [String: Any] else { return true }
    if let onConsole = d["kCGSSessionOnConsoleKey"] as? Bool, !onConsole { return true }
    let v = d["CGSSessionScreenIsLocked"]
    return (v as? Bool) ?? ((v as? Int).map { $0 != 0 } ?? false)
}

// MARK: the key

enum Failure: Error { case cancelled, noKey, keyUnusable, other }

protocol Signer {
    func publicKeyDER() -> Data
    func sign(_ message: Data) throws -> Data
}

final class SecureEnclaveSigner: Signer {
    let key: SecureEnclave.P256.Signing.PrivateKey
    init(key: SecureEnclave.P256.Signing.PrivateKey) { self.key = key }
    func publicKeyDER() -> Data { key.publicKey.derRepresentation }
    func sign(_ message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}

final class SoftSigner: Signer {
    let key: P256.Signing.PrivateKey
    let ask: Ask?
    init(key: P256.Signing.PrivateKey, ask: Ask?) { self.key = key; self.ask = ask }
    func publicKeyDER() -> Data { key.publicKey.derRepresentation }
    func sign(_ message: Data) throws -> Data {
        #if VK_TEST
        var waited = 0
        while waited < testSignDelayMs {
            if ask?.isClosed ?? false { log("test: dialog closed before the fingerprint"); throw Failure.cancelled }
            usleep(10_000); waited += 10
        }
        #endif
        return try key.signature(for: message).derRepresentation
    }
}

func makeKeyData(context: LAContext) throws -> (Data, Signer) {
    #if VK_TEST
    if testSoftKey {
        let k = P256.Signing.PrivateKey()
        return (k.rawRepresentation, SoftSigner(key: k, ask: nil))
    }
    #endif
    var err: Unmanaged<CFError>?
    // biometryCurrentSet: a fingerprint only, never the login password, and a
    // changed set of fingerprints makes the key unusable.
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], &err) else { throw Failure.other }
    let k = try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac, authenticationContext: context)
    return (k.dataRepresentation, SecureEnclaveSigner(key: k))
}

func loadSigner(context: LAContext, ask: Ask) throws -> Signer {
    guard let data = FileManager.default.contents(atPath: keyPath()) else { throw Failure.noKey }
    #if VK_TEST
    if testSoftKey { return SoftSigner(key: try P256.Signing.PrivateKey(rawRepresentation: data), ask: ask) }
    #endif
    do {
        return SecureEnclaveSigner(key: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: context))
    } catch { throw Failure.keyUnusable }
}

func writeKeyFile(_ data: Data) throws {
    let path = keyPath()
    let dir = (path as NSString).deletingLastPathComponent
    try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let tmp = path + ".new"
    try? FileManager.default.removeItem(atPath: tmp)
    guard FileManager.default.createFile(atPath: tmp, contents: data, attributes: [.posixPermissions: 0o600]) else { throw Failure.other }
    if rename(tmp, path) != 0 { throw Failure.other }
}

// MARK: asks

// An Ask is one thing the gateway wants signed: an operation (ask) or the
// first signature of a new key (enroll).
final class Ask {
    let kind: String
    let nonce: String
    let text: String
    let expires: Date
    let session: Session
    private let lock = NSLock()
    private var closed = false
    private var context: LAContext?

    init(kind: String, nonce: String, text: String, expires: Date, session: Session) {
        self.kind = kind; self.nonce = nonce; self.text = text; self.expires = expires; self.session = session
    }

    var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return closed }

    func close() {
        lock.lock(); closed = true; let c = context; lock.unlock()
        c?.invalidate() // takes the dialog away
    }

    // begin gives the dialog's context, or nil when the ask closed already.
    func begin() -> LAContext? {
        lock.lock(); defer { lock.unlock() }
        if closed { return nil }
        let c = LAContext()
        c.localizedReason = text
        context = c
        return c
    }

    var message: Data { Data(("vakhter touch_id v1\n" + nonce + "\n" + text).utf8) }
}

// MARK: the connection

final class Session {
    let fd: Int32
    private let writeLock = NSLock()
    init(fd: Int32) { self.fd = fd }

    func send(_ object: [String: Any]) {
        guard var data = try? JSONSerialization.data(withJSONObject: object) else { return }
        data.append(0x0a)
        writeLock.lock(); defer { writeLock.unlock() }
        data.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress! + off, raw.count - off)
                if n <= 0 { return }
                off += n
            }
        }
    }

    // lines calls handle for each line until the gateway closes the connection.
    func lines(_ handle: ([String: Any]) -> Void) {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { return }
            buffer.append(chunk, count: n)
            while let nl = buffer.firstIndex(of: 0x0a) {
                let line = buffer.subdata(in: buffer.startIndex..<nl)
                buffer.removeSubrange(buffer.startIndex...nl)
                if let obj = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] { handle(obj) }
            }
            if buffer.count > 1 << 20 { return }
        }
    }
}

func connectSocket(_ path: String) -> Int32? {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return nil }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); return nil }
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        for (i, b) in bytes.enumerated() { raw[i] = b }
        raw[bytes.count] = 0
    }
    let ok = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if ok != 0 { close(fd); return nil }
    return fd
}

// MARK: the worker

// The worker takes one ask at a time. It holds an ask while the screen is
// locked, and shows its dialog when the screen unlocks before the ask expires.
final class Worker {
    private let cond = NSCondition()
    private var queue: [Ask] = []

    func add(_ ask: Ask) { cond.lock(); queue.append(ask); cond.broadcast(); cond.unlock() }

    func close(nonce: String) {
        cond.lock(); let hit = queue.filter { $0.nonce == nonce }; cond.unlock()
        hit.forEach { $0.close() }
    }

    func closeAll(of session: Session) {
        cond.lock(); let hit = queue.filter { $0.session === session }; cond.unlock()
        hit.forEach { $0.close() }
    }

    private func next() -> Ask {
        cond.lock(); defer { cond.unlock() }
        while queue.isEmpty { cond.wait() }
        return queue[0] // stays in the queue while it runs, so that a close can find it
    }

    private func finish(_ ask: Ask) {
        ask.close()
        cond.lock(); queue.removeAll { $0 === ask }; cond.unlock()
    }

    func run() {
        while true {
            let ask = next()
            // A locked screen shows no dialog; the phone asks. Look again at once when the screen unlocks.
            while !ask.isClosed && Date() < ask.expires && isLocked() { usleep(300_000) }
            if ask.isClosed || Date() >= ask.expires { finish(ask); continue }
            handle(ask)
            finish(ask)
        }
    }

    private func handle(_ ask: Ask) {
        guard let context = ask.begin() else { return }
        do {
            var enrolled: (Data, Signer)? = nil
            let signer: Signer
            if ask.kind == "enroll" {
                let made = try makeKeyData(context: context)
                enrolled = made
                signer = made.1
            } else {
                signer = try loadSigner(context: context, ask: ask)
            }
            // The Secure Enclave signs only after the fingerprint, in a dialog with the gateway's text.
            let signature = try signer.sign(ask.message)
            if ask.isClosed { return }
            if let (blob, _) = enrolled {
                try writeKeyFile(blob)
                ask.session.send(["type": "enrolled", "nonce": ask.nonce, "public_key": signer.publicKeyDER().base64EncodedString(), "signature": signature.base64EncodedString()])
            } else {
                ask.session.send(["type": "proof", "nonce": ask.nonce, "signature": signature.base64EncodedString()])
            }
        } catch let f as Failure {
            report(ask, f)
        } catch let e as LAError {
            report(ask, e.code == .userCancel || e.code == .systemCancel || e.code == .appCancel ? .cancelled : .other)
        } catch {
            // A key that the Secure Enclave refuses, for example after the fingerprints changed.
            report(ask, ask.isClosed ? .cancelled : .keyUnusable)
        }
    }

    private func report(_ ask: Ask, _ f: Failure) {
        if ask.isClosed { return }
        let reason: String
        switch f {
        case .cancelled: reason = "cancelled"
        case .noKey: reason = "no_key"
        case .keyUnusable: reason = "key_unusable"
        case .other: reason = "error"
        }
        ask.session.send(["type": "failed", "nonce": ask.nonce, "kind": ask.kind, "reason": reason])
    }
}

// MARK: main

signal(SIGPIPE, SIG_IGN)
let worker = Worker()
Thread.detachNewThread { worker.run() }

while true {
    guard let fd = connectSocket(socketPath()) else { sleep(2); continue }
    let session = Session(fd: fd)
    let hasKey = FileManager.default.fileExists(atPath: keyPath())
    session.send(["op": "prompt.attach", "args": ["has_key": hasKey]])
    session.lines { msg in
        guard let type = msg["type"] as? String, let nonce = msg["nonce"] as? String else { return }
        switch type {
        case "ask", "enroll":
            guard let text = msg["text"] as? String, let ms = msg["expires_ms"] as? Double else { return }
            worker.add(Ask(kind: type, nonce: nonce, text: text, expires: Date(timeIntervalSince1970: ms / 1000), session: session))
        case "close":
            worker.close(nonce: nonce)
        default: break
        }
    }
    worker.closeAll(of: session)
    close(fd)
    sleep(1)
}
