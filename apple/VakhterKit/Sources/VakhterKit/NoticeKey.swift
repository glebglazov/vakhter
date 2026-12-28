import CryptoKit
import Foundation
import Security

/// The key that opens the words of a notice, and nothing else. It is in the Secure
/// Enclave. The app makes it, and the extension that iOS starts for a notice uses
/// it, so it is in a keychain group of the two. The other keys are not there.
public struct NoticeKey: Sendable {
    private let key: SecureEnclave.P256.KeyAgreement.PrivateKey

    public var publicKey: PublicKey {
        get throws { try PublicKey(point: key.publicKey.x963Representation) }
    }

    /// The key that the app made before; nil when there is none.
    public init?(in group: String) throws {
        var out: CFTypeRef?
        let status = SecItemCopyMatching(Self.item(group).merging([kSecReturnData: true]) { $1 } as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw Self.failure(status) }
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data)
    }

    /// Gives the key, and makes it the first time.
    public static func make(in group: String) throws -> NoticeKey {
        if let old = try? NoticeKey(in: group) { return old }
        var error: Unmanaged<CFError>?
        // A notice comes to a locked iPhone too.
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error)
        else { throw Failure("The key for notices was not made.") }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        SecItemDelete(item(group) as CFDictionary) // one of another device, which does not work here
        let status = SecItemAdd(item(group).merging([
            // Only this Secure Enclave can use it: it is no plain key.
            kSecValueData: key.dataRepresentation, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]) { $1 } as CFDictionary, nil)
        guard status == errSecSuccess else { throw failure(status) }
        return NoticeKey(key: key)
    }

    private init(key: SecureEnclave.P256.KeyAgreement.PrivateKey) { self.key = key }

    /// What the request of this gateway is about.
    public func open(_ words: Data, gateway: String, request: String) throws -> Ask {
        try openWords(words, gateway: gateway, request: request, key: key)
    }

    private static func item(_ group: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "vakhter.notice", kSecAttrAccessGroup: group, kSecUseDataProtectionKeychain: true]
    }

    private static func failure(_ status: OSStatus) -> Failure {
        Failure(SecCopyErrorMessageString(status, nil) as String? ?? "The keychain gave the error \(status).")
    }
}

/// The words are the point of the key of the sender, and then the text. They open
/// only for the gateway and the request that they were written for.
func openWords(_ words: Data, gateway: String, request: String, key: some HPKEDiffieHellmanPrivateKey) throws -> Ask {
    let info = Data("vakhter/notice-words/1\n\(gateway)\n\(request)".utf8)
    var box = try HPKE.Recipient(
        privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256, info: info, encapsulatedKey: words.prefix(65))
    return try JSONDecoder().decode(Ask.self, from: box.open(words.dropFirst(65)))
}
