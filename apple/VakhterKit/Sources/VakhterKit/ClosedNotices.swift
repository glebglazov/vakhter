import Foundation

/// The IDs of the notices that only say that a request is closed. The others
/// stay: a request that still waits has the kind `request`.
public func closedNotices(_ shown: [(id: String, info: [AnyHashable: Any])]) -> [String] {
    shown.filter { $0.info["kind"] as? String == "closed" }.map(\.id)
}
