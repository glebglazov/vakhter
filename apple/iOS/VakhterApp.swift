import SwiftUI

@main
struct VakhterApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var model = PhoneModel()

    var body: some Scene {
        WindowGroup { RootView().environment(model).environment(model as Model) }
    }
}

struct RootView: View {
    @Environment(Model.self) private var model
    @Environment(\.scenePhase) private var phase

    var body: some View {
        Group {
            if let problem = model.problem {
                StartAgainView(problem: problem)
            } else if model.book == nil {
                WelcomeView()
            } else {
                HomeView()
            }
        }
        // A new version of the list ends the open calls, so each computer hears
        // of it at once. In the background iOS stops the app, so nothing waits.
        .task(id: Watch(active: phase != .background, roster: model.book?.chain.newest.hash.description)) {
            if phase != .background { await model.watch() }
        }
    }

    private struct Watch: Equatable {
        let active: Bool
        let roster: String?
    }
}
