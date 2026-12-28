import UserNotifications
import VakhterKit

/// iOS starts this for a notice with words that Apple could not read, and shows
/// what it gives. When it gives nothing in time, iOS shows the notice as it came.
final class NoticeService: UNNotificationServiceExtension {
    override func didReceive(_ request: UNNotificationRequest, withContentHandler show: @escaping (UNNotificationContent) -> Void) {
        let info = request.content.userInfo
        guard let new = request.content.mutableCopy() as? UNMutableNotificationContent,
              let group = Bundle.main.object(forInfoDictionaryKey: "NoticeGroup") as? String,
              let gateway = info["gateway"] as? String, let nonce = info["request"] as? String,
              let words = (info["words"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let ask = try? NoticeKey(in: group)?.open(words, gateway: gateway, request: nonce)
        else { return show(request.content) }
        (new.title, new.body) = (ask.work, ask.notice(on: gateway))
        show(new)
    }
}
