import UIKit
import UserNotifications
import VakhterKit

/// What iOS tells the app about notices. A tap on one opens the app, which then
/// asks each computer what waits: the notice itself is never the source.
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_: UIApplication, didFinishLaunchingWithOptions _: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(_: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Notices.registered(.success(token.map { String(format: "%02x", $0) }.joined()))
    }

    func application(_: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: any Error) {
        Notices.registered(.failure(error))
    }

    /// A request is closed. iOS shows this notice in place of the one that asks,
    /// and may come here a moment before it does.
    func application(_: UIApplication, didReceiveRemoteNotification info: [AnyHashable: Any]) async -> UIBackgroundFetchResult {
        guard let request = info["request"] as? String else { return .noData }
        for _ in 0..<3 {
            await Notices.remove { $0.request == request }
            try? await Task.sleep(for: .milliseconds(500))
        }
        return .newData
    }

    /// The open app shows a request in its list.
    nonisolated func userNotificationCenter(_: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions {
        Notices.About(n).request == nil ? [.banner, .list, .sound] : []
    }
}

@MainActor
enum Notices {
    struct Off: LocalizedError {
        var errorDescription: String? { "Notices are off, so you see a request only while this app is open." }
    }

    /// Which request of which computer a notice is about.
    struct About: Sendable {
        let gateway, request: String?

        nonisolated init(_ n: UNNotification) {
            let info = n.request.content.userInfo
            (gateway, request) = (info["gateway"] as? String, info["request"] as? String)
        }
    }

    private static var waiting: [CheckedContinuation<String, any Error>] = []

    static func registered(_ result: Result<String, any Error>) {
        for w in waiting { w.resume(with: result) }
        waiting = []
    }

    /// Where Apple delivers the notices of this app. The first call asks the
    /// person.
    static func address() async throws -> PushAddress {
        guard try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) else { throw Off() }
        let app = Bundle.main.bundleIdentifier ?? ""
        #if targetEnvironment(simulator)
        // The sandbox plays Apple, and finds the simulator by its UDID.
        let udid = ProcessInfo.processInfo.environment["SIMULATOR_UDID"] ?? ""
        return PushAddress(token: udid.replacing("-", with: "").lowercased(), app: app, development: true)
        #else
        let token = try await withCheckedThrowingContinuation { c in
            waiting.append(c)
            UIApplication.shared.registerForRemoteNotifications()
        }
        return PushAddress(token: token, app: app, development: Profile.development)
        #endif
    }

    /// The key for the words of a notice.
    static func key() throws -> NoticeKey {
        try NoticeKey.make(in: Bundle.main.object(forInfoDictionaryKey: "NoticeGroup") as? String ?? "")
    }

    /// Takes away the notices that iOS shows and that fit.
    nonisolated static func remove(_ fits: @Sendable (About) -> Bool) async {
        let center = UNUserNotificationCenter.current()
        let gone = await center.deliveredNotifications().filter { fits(About($0)) }.map(\.request.identifier)
        center.removeDeliveredNotifications(withIdentifiers: gone)
    }
}
