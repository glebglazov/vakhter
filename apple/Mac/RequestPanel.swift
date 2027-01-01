import AppKit
import SwiftUI
import VakhterKit

/// The panel with the requests that wait. It takes the keyboard when it opens,
/// because macOS turns the sensor off in a window without it. The app in front
/// stays in front, and gets the keyboard back when the panel closes.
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

    func open(_ id: String? = nil) {
        if let id { state.request = id }
        state.isOpen = true
        window.layoutIfNeeded()
        if let screen = NSScreen.main?.visibleFrame {
            window.setFrameTopLeftPoint(NSPoint(x: screen.maxX - window.frame.width - 16, y: screen.maxY - 16))
        }
        window.orderFrontRegardless()
        window.makeKey()
    }

    func windowWillClose(_: Notification) { state.isOpen = false }
}

@MainActor @Observable
final class PanelState {
    var isOpen = false
    var request: String? // the one that the panel shows
}

/// One request at a time, so it is always clear what a touch approves.
struct RequestsView: View {
    @Environment(Model.self) private var model
    let state: PanelState

    var body: some View {
        let all = model.waiting
        let at = all.firstIndex { $0.id == state.request } ?? 0
        WholePoints {
            VStack(alignment: .leading, spacing: 12) {
                if all.isEmpty {
                    Text("No request waits.").foregroundStyle(.secondary)
                } else {
                    if all.count > 1 { pages(all, at) }
                    RequestPage(waiting: all[at], isOpen: state.isOpen)
                }
            }
            .padding(16)
            // The lines of a policy file are longer than those of a request.
            .frame(width: all.contains { $0.request.policyOffer != nil } ? 680 : 440, alignment: .leading)
        }
        // The list has the first to end at its start. A request that comes later
        // must not take the place of the one that the owner reads.
        .onChange(of: all.isEmpty ? nil : all[at].id, initial: true) { state.request = $1 }
    }

    private func pages(_ all: [Waiting], _ at: Int) -> some View {
        HStack {
            Text("Request \(at + 1) of \(all.count)").font(.subheadline).foregroundStyle(.secondary)
            Spacer()
            Button("Previous request", systemImage: "chevron.left") { state.request = all[at - 1].id }.disabled(at == 0)
            Button("Next request", systemImage: "chevron.right") { state.request = all[at + 1].id }.disabled(at == all.count - 1)
        }
        .labelStyle(.iconOnly)
    }
}

/// Rounds the size of its content up to whole points. The panel takes its size from
/// its content, but a window has only whole points: with a half point more, the two
/// changed each other's size without end, and macOS ended the app.
private struct WholePoints: Layout {
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache _: inout ()) -> CGSize {
        let size = subviews.first?.sizeThatFits(proposal) ?? .zero
        return CGSize(width: size.width.rounded(.up), height: size.height.rounded(.up))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache _: inout ()) {
        subviews.first?.place(at: bounds.origin, proposal: proposal)
    }
}

private struct RequestPage: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    let isOpen: Bool

    var body: some View {
        switch Result(catching: { try model.change(for: waiting) }) {
        case .success(let change?) where change.hasRelease:
            // A program on this Mac could then give each computer a program for root.
            RequestText(waiting: waiting, change: change)
            Label("Approve this on your iPhone or iPad. A Mac cannot.", systemImage: "iphone")
        case .success(let change) where !(waiting.request.policyOffer?.cas ?? []).isEmpty:
            // The root of a Mac app would be trust for a key that no other Mac knows.
            RequestText(waiting: waiting, change: change)
            Label("This change has a new host. Approve it on your iPhone or iPad. A Mac cannot.", systemImage: "iphone")
        case .success(let change):
            ReadAndTouch(isOpen: isOpen) {
                RequestText(waiting: waiting, change: change)
            } approve: {
                try await model.approve(waiting, change, key: $0)
            }
            // Another text needs another finger.
            .id(change).id(waiting.id)
        case .failure(let e):
            RequestText(waiting: waiting, change: nil)
            NoChangeText(error: e)
        }
    }
}
