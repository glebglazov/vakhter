import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI
import VakhterKit

/// The panel with the requests that wait. It comes to the front without the
/// keyboard, so what the owner types goes on to where they type it. A click
/// anywhere in it gives it the keyboard.
@MainActor
final class RequestPanel: NSObject, NSWindowDelegate {
    private let window: NSPanel
    private var shown: Set<String> = []
    private let state = PanelState()

    init(model: MacModel) {
        window = NSPanel(contentRect: .zero, styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: true)
        window.title = "vakhter"
        window.level = .floating
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        (window.hidesOnDeactivate, window.isReleasedWhenClosed) = (false, false)
        let content = NSHostingController(rootView: RequestsView(state: state).environment(model).environment(model as Model))
        content.sizingOptions = .preferredContentSize
        window.contentViewController = content
        super.init()
        window.delegate = self
    }

    /// Opens for a request that it did not show yet. The owner can close the
    /// panel, and then it stays closed until the next one.
    func show(_ ids: [String]) {
        let new = Set(ids)
        defer { shown = new }
        if new.isEmpty {
            state.isOpen = false
            return window.orderOut(nil)
        }
        if !new.isSubset(of: shown) { open() }
    }

    func open() {
        window.layoutIfNeeded()
        if let screen = NSScreen.main?.visibleFrame {
            window.setFrameTopLeftPoint(NSPoint(x: screen.maxX - window.frame.width - 16, y: screen.maxY - 16))
        }
        window.orderFrontRegardless()
        state.isOpen = true
    }

    func windowWillClose(_: Notification) { state.isOpen = false }
}

/// The sensor listens only while the panel is open.
@MainActor @Observable
final class PanelState {
    var isOpen = false
}

struct RequestsView: View {
    @Environment(Model.self) private var model
    let state: PanelState

    var body: some View {
        // A long text of many requests scrolls, a short one has no empty space.
        ViewThatFits(in: .vertical) {
            rows(whole: true)
            ScrollView { rows(whole: false) }
        }
        // The lines of a policy file are longer than those of a request.
        .frame(width: model.waiting.contains { $0.request.policy != nil } ? 680 : 440)
        .frame(maxHeight: 560)
    }

    /// The sensor listens at once only when it is clear what a touch approves: one
    /// request waits, and the owner sees the whole text of it.
    private func rows(whole: Bool) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.waiting.isEmpty { Text("No request waits.").foregroundStyle(.secondary) }
            ForEach(model.waiting) { w in
                if w != model.waiting.first { Divider() }
                PanelRow(waiting: w, listens: whole && state.isOpen && model.waiting.count == 1)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A request with the sensor, or with the button after the sensor stopped.
private struct PanelRow: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    let listens: Bool
    @State private var stopped = false
    @State private var error: String?

    var body: some View {
        #if SANDBOX
        RequestRow(waiting: waiting) // its key asks for no finger
        #else
        if listens, !stopped, let change = try? model.change(for: waiting) as PolicyChange?? {
            VStack(alignment: .leading, spacing: 10) {
                RequestText(waiting: waiting, change: change)
                // Another text needs another finger.
                TouchToApprove(waiting: waiting, change: change) { (stopped, error) = (true, $0) }.id(change)
            }
            .padding(.vertical, 4)
        } else {
            RequestRow(waiting: waiting, error: error)
        }
        #endif
    }
}

/// Listens for a finger while it is on the screen.
private struct TouchToApprove: View {
    @Environment(MacModel.self) private var model
    let waiting: Waiting
    let change: PolicyChange?
    let stopped: (String?) -> Void
    @State private var context = LAContext()
    @State private var gone = false

    var body: some View {
        HStack(spacing: 12) {
            Sensor(context: context).fixedSize()
            Text("Touch the sensor to approve")
        }
        .frame(maxWidth: .infinity)
        .onAppear {
            Task {
                do {
                    // A finger that is on its way to something else must not approve this.
                    try await Task.sleep(for: .seconds(1))
                    if gone { return }
                    try await model.approve(waiting, change, in: context)
                } catch {
                    if !gone { stopped(error is CancellationError ? nil : error.localizedDescription) }
                }
            }
        }
        .onDisappear {
            gone = true
            context.invalidate()
        }
    }
}

private struct Sensor: NSViewRepresentable {
    let context: LAContext

    func makeNSView(context _: Context) -> LAAuthenticationView { LAAuthenticationView(context: context, controlSize: .regular) }
    func updateNSView(_: LAAuthenticationView, context _: Context) {}
}
