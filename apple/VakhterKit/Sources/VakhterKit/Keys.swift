import Foundation
import LocalAuthentication
import Security

/// A key that signs. The tests use one in memory.
public protocol SigningKey: Sendable {
    var publicKey: PublicKey { get }
    /// Signs the SHA-256 of the message, in DER. `reason` is in the question for
    /// a finger; a key that asks for nothing does not use it.
    func sign(_ message: Data, reason: String) async throws -> Data
    /// Signs each message, with one question for all of them.
    func sign(_ messages: [Data], reason: String) async throws -> [Data]
}

extension SigningKey {
    public func sign(_ messages: [Data], reason: String) async throws -> [Data] {
        var out: [Data] = []
        for m in messages { out.append(try await sign(m, reason: reason)) }
        return out
    }
}

/// A key in the Secure Enclave. The keychain holds only a reference to it, for
/// this app, and no backup has it.
public struct EnclaveKey: SigningKey {
    public enum Use: String, Sendable {
        /// Asks for a face or a finger for each signature. A new face or finger on
        /// the device ends the key, so nobody can add their own and approve.
        case approve
        /// Asks for nothing: it only says which app calls.
        case read

        /// A simulator refuses a key that asks for a face, so there the app asks
        /// before it signs. That is no protection, and good only for a test.
        var asks: Bool {
            #if targetEnvironment(simulator)
            false
            #else
            self == .approve
            #endif
        }
    }

    public let publicKey: PublicKey
    private let use: Use
    /// Only `sign` and the view that shows it use it, and LocalAuthentication
    /// calls it from any thread.
    nonisolated(unsafe) private var context: LAContext?

    /// Gives the key that the app made before; nil when there is none.
    public init?(existing use: Use) throws {
        guard let key = try Self.find(use, nil) else { return nil }
        (self.use, publicKey) = (use, try Self.publicKey(of: key))
    }

    /// Makes a new key in place of the old one.
    public init(new use: Use) throws {
        try Self.delete(use)
        var error: Unmanaged<CFError>?
        let access = try Self.access(use)
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true, kSecAttrApplicationTag: Self.tag(use), kSecAttrAccessControl: access,
            ] as [CFString: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw Self.failure(error) }
        (self.use, publicKey) = (use, try Self.publicKey(of: key))
    }

    public static func delete(_ use: Use) throws {
        let status = SecItemDelete(query(use) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status) }
    }

    /// The same key, for one signature. It asks for the finger in the view that is
    /// paired with the context, and not in a window of the system.
    public func asking(in context: LAContext) -> EnclaveKey {
        var key = self
        key.context = context
        return key
    }

    public func sign(_ message: Data, reason: String) async throws -> Data {
        if let context { return try await sign([message], reason: reason, in: context)[0] }
        #if targetEnvironment(simulator)
        if use == .approve {
            try await LAContext().evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        }
        #endif
        // The question for a face or a finger blocks the thread that signs.
        return try await withCheckedThrowingContinuation { done in
            DispatchQueue.global(qos: .userInitiated).async {
                done.resume(with: Result { try signNow(message, reason: reason, LAContext()) })
            }
        }
    }

    public func sign(_ messages: [Data], reason: String) async throws -> [Data] {
        if messages.count == 1 { return [try await sign(messages[0], reason: reason)] }
        return try await sign(messages, reason: reason, in: context ?? LAContext())
    }

    /// Asks once, signs all messages with that answer, and ends the context, so the
    /// answer signs nothing that came later.
    private func sign(_ messages: [Data], reason: String, in context: LAContext) async throws -> [Data] {
        defer { context.invalidate() }
        do {
            #if targetEnvironment(simulator)
            if use == .approve { try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) }
            #else
            try await context.evaluateAccessControl(Self.access(use), operation: .useKeySign, localizedReason: reason)
            #endif
        } catch { throw Self.failure(error) }
        return try messages.map { try signNow($0, reason: reason, context) }
    }

    /// Takes a new context for each question, so no answer counts twice.
    private func signNow(_ message: Data, reason: String, _ context: LAContext) throws -> Data {
        if use == .approve { context.localizedReason = reason }
        guard let key = try Self.find(use, context), try Self.publicKey(of: key) == publicKey
        else { throw Failure("The key of this app is gone.") }
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error)
        else { throw Self.failure(error) }
        return sig as Data
    }

    private static func access(_ use: Use) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        let accessible = use.asks ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard let access = SecAccessControlCreateWithFlags(
            nil, accessible, use.asks ? [.privateKeyUsage, .biometryCurrentSet] : .privateKeyUsage, &error)
        else { throw failure(error) }
        return access
    }

    private static func tag(_ use: Use) -> Data { Data("vakhter.\(use.rawValue)".utf8) }

    private static func query(_ use: Use) -> [CFString: Any] {
        [kSecClass: kSecClassKey, kSecAttrApplicationTag: tag(use), kSecUseDataProtectionKeychain: true]
    }

    private static func find(_ use: Use, _ context: LAContext?) throws -> SecKey? {
        var q = query(use)
        q[kSecReturnRef] = true
        if let context { q[kSecUseAuthenticationContext] = context }
        var out: CFTypeRef?
        switch SecItemCopyMatching(q as CFDictionary, &out) {
        case errSecSuccess: return (out as! SecKey)
        case errSecItemNotFound: return nil
        case let status: throw failure(status)
        }
    }

    private static func publicKey(of key: SecKey) throws -> PublicKey {
        var error: Unmanaged<CFError>?
        guard let pub = SecKeyCopyPublicKey(key), let point = SecKeyCopyExternalRepresentation(pub, &error)
        else { throw failure(error) }
        return try PublicKey(point: point as Data)
    }

    private static func failure(_ status: OSStatus) -> Failure {
        Failure(SecCopyErrorMessageString(status, nil) as String? ?? "The keychain gave the error \(status).")
    }

    private static func failure(_ error: Unmanaged<CFError>?) -> any Error {
        guard let error = error?.takeRetainedValue() else { return Failure("The key does not work.") }
        return failure(error as any Error)
    }

    /// The owner or the system ended the question: that is no error to show.
    private static func failure(_ error: any Error) -> any Error {
        let ns = error as NSError
        if ns.domain == LAError.errorDomain, [LAError.userCancel, .systemCancel, .appCancel, .invalidContext, .notInteractive].map(\.rawValue).contains(ns.code) {
            return CancellationError()
        }
        return ns
    }
}
