@preconcurrency import UserNotifications
import VakhterKit

/// iOS starts this for a notice with words that Apple could not read, and for one
/// that a request is closed. It starts also when iOS does not wake the app. It
/// shows what this gives. When this gives nothing in time, iOS shows the notice as
/// it came.
final class NoticeService: UNNotificationServiceExtension {
    override func didReceive(_ request: UNNotificationRequest, withContentHandler show: @escaping (UNNotificationContent) -> Void) {
        nonisolated(unsafe) let show = show
        let content = opened(request.content)
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { shown in
            center.removeDeliveredNotifications(withIdentifiers: closedNotices(shown.map { ($0.request.identifier, $0.request.content.userInfo) }))
            // The removal gives no sign of its end, and iOS can stop this after
            // `show`. The answer to a second question comes after the removal.
            center.getDeliveredNotifications { _ in show(content) }
        }
    }

    private func opened(_ content: UNNotificationContent) -> UNNotificationContent {
        let info = content.userInfo
        guard let new = content.mutableCopy() as? UNMutableNotificationContent,
              let group = Bundle.main.object(forInfoDictionaryKey: "NoticeGroup") as? String,
              let gateway = info["gateway"] as? String, let nonce = info["request"] as? String,
              let words = (info["words"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let ask = try? NoticeKey(in: group)?.open(words, gateway: gateway, request: nonce)
        else { return content }
        (new.title, new.body) = (ask.work, ask.notice(on: gateway))
        return new
    }
}
