import SwiftUI
import VakhterKit

@main
struct VakhterMacApp: App {
    @State private var model: MacModel
    @Environment(\.openWindow) private var openWindow

    init() {
        let model = MacModel()
        _model = State(initialValue: model)
        // The app has no window most of the time, so this is not in a view.
        Task { @MainActor in model.start() }
    }

    var body: some Scene {
        MenuBarExtra {
            if !model.waiting.isEmpty {
                Button("Show what waits") { model.openRequests() }
                Divider()
            }
            Button("Open vakhter") {
                openWindow(id: "main")
                NSApp.activate()
            }
            Button("Quit vakhter") { NSApp.terminate(nil) }
        } label: {
            Image(systemName: model.book == nil || model.problem != nil ? "key.slash" : model.waiting.isEmpty ? "key" : "key.fill")
            if !model.waiting.isEmpty { Text("\(model.waiting.count)") }
        }

        Window("vakhter", id: "main") {
            MainView().environment(model).environment(model as Model).frame(minWidth: 420, minHeight: 480)
        }
        .defaultLaunchBehavior(model.book == nil || model.problem != nil ? .presented : .suppressed)
        .defaultSize(width: 460, height: 620)
        .restorationBehavior(.disabled)
    }
}
