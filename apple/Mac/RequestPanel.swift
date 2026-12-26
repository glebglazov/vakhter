import AppKit
import SwiftUI
import VakhterKit

/// The panel with the requests that wait. It comes to the front without the
/// keyboard, so what the owner types goes on to where they type it.
@MainActor
final class RequestPanel {
    private let window: NSPanel
    private var shown: Set<String> = []

    init(model: Model) {
        window = NSPanel(contentRect: .zero, styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: true)
        window.title = "vakhter"
        window.level = .floating
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        (window.hidesOnDeactivate, window.isReleasedWhenClosed, window.becomesKeyOnlyIfNeeded) = (false, false, true)
        let content = NSHostingController(rootView: RequestsView().environment(model))
        content.sizingOptions = .preferredContentSize
        window.contentViewController = content
    }

    /// Opens for a request that it did not show yet. The owner can close the
    /// panel, and then it stays closed until the next one.
    func show(_ ids: [String]) {
        let new = Set(ids)
        defer { shown = new }
        if new.isEmpty { return window.orderOut(nil) }
        if !new.isSubset(of: shown) { open() }
    }

    func open() {
        window.layoutIfNeeded()
        if let screen = NSScreen.main?.visibleFrame {
            window.setFrameTopLeftPoint(NSPoint(x: screen.maxX - window.frame.width - 16, y: screen.maxY - 16))
        }
        window.orderFrontRegardless()
    }
}

struct RequestsView: View {
    @Environment(Model.self) private var model

    var body: some View {
        // A long text of many requests scrolls, a short one has no empty space.
        ViewThatFits(in: .vertical) {
            rows
            ScrollView { rows }
        }
        .frame(width: 440)
        .frame(maxHeight: 560)
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.waiting.isEmpty { Text("No request waits.").foregroundStyle(.secondary) }
            ForEach(model.waiting) { w in
                if w != model.waiting.first { Divider() }
                RequestRow(waiting: w)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
