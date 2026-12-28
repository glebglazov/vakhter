import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI
import VakhterKit

/// The one way to approve on a Mac: a text, and below it the sensor, which listens
/// with no press. It starts when the end of the text was on the screen. Give each
/// text its own `id`, so that a touch never counts for a text that came later.
struct ReadAndTouch<Content: View>: View {
    let isOpen: Bool // the sensor listens only in a window that the owner sees
    @ViewBuilder let text: Content
    let approve: (any SigningKey) async throws -> Void
    @State private var height: CGFloat = 460
    @State private var isRead = false
    @State private var stopped = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // As high as its text, up to a limit. Not a ViewThatFits: a part of a
            // point made it change its choice without end, and macOS ended the app.
            ScrollView {
                VStack(spacing: 0) {
                    lines
                    Color.clear.frame(height: 1).onScrollVisibilityChange { if $0 { isRead = true } }
                }
                .onGeometryChange(for: CGFloat.self) { $0.size.height.rounded(.up) } action: { height = $0 }
            }
            .scrollBounceBehavior(.basedOnSize)
            .frame(height: min(height, 460))
            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            Group {
                if !isRead {
                    Label("Scroll to the end to approve", systemImage: "arrow.down").foregroundStyle(.secondary)
                } else if stopped {
                    Button("Listen again") { (stopped, error) = (false, nil) }
                } else if isOpen {
                    Listening(approve: approve) { (stopped, error) = (true, $0) }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 44)
        }
    }

    private var lines: some View {
        VStack(alignment: .leading, spacing: 10) { text }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// Listens for one finger while it is on the screen.
private struct Listening: View {
    @Environment(MacModel.self) private var model
    @Environment(\.controlActiveState) private var windowState
    let approve: (any SigningKey) async throws -> Void
    let stopped: (String?) -> Void
    @State private var context = LAContext()
    @State private var gone = false

    var body: some View {
        #if SANDBOX
        Button("Approve") { Task { await run() } } // its key asks for no finger
        #else
        HStack(spacing: 12) {
            Sensor(context: context).fixedSize()
            // macOS turns the sensor off while another window has the keyboard.
            Text(windowState == .key ? "Touch the sensor to approve" : "Click here, then touch the sensor")
        }
        .onAppear {
            Task {
                // A finger that is on its way to something else must not approve this.
                try? await Task.sleep(for: .seconds(1))
                if !gone { await run() }
            }
        }
        .onDisappear {
            gone = true
            context.invalidate()
        }
        #endif
    }

    private func run() async {
        guard !model.sensorIsTaken else { return stopped("Another window of vakhter uses the sensor.") }
        model.sensorIsTaken = true
        defer { model.sensorIsTaken = false }
        do {
            try await approve(model.approveKey(asking: context))
        } catch {
            if !gone { stopped(error is CancellationError ? nil : error.localizedDescription) }
        }
    }
}

private struct Sensor: NSViewRepresentable {
    let context: LAContext

    func makeNSView(context _: Context) -> LAAuthenticationView { LAAuthenticationView(context: context, controlSize: .regular) }
    func updateNSView(_: LAAuthenticationView, context _: Context) {}
}
