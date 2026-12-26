#if !SANDBOX
import Foundation
import Security
import VakhterKit

/// Where the app keeps its Book: in the keychain of this app. On a Mac each
/// program of the owner can write each file of the owner, an agent too. So a file
/// could give the app another list, with other names for the computers.
enum BookStore {
    private static var item: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "vakhter.book", kSecUseDataProtectionKeychain: true]
    }

    static func read() throws -> Data? {
        var out: CFTypeRef?
        let status = SecItemCopyMatching(item.merging([kSecReturnData: true]) { $1 } as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        try check(status)
        return out as? Data
    }

    static func write(_ data: Data) throws {
        let value = [kSecValueData: data] as CFDictionary
        let status = SecItemUpdate(item as CFDictionary, value)
        if status != errSecItemNotFound { return try check(status) }
        try check(SecItemAdd(item.merging([
            kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]) { $1 } as CFDictionary, nil))
    }

    static func delete() { SecItemDelete(item as CFDictionary) }

    private static func check(_ status: OSStatus) throws {
        guard status == errSecSuccess
        else { throw Failure(SecCopyErrorMessageString(status, nil) as String? ?? "The keychain gave the error \(status).") }
    }
}
#endif
