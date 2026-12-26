import CoreImage.CIFilterBuiltins
import SwiftUI
import VakhterKit

struct ReachLabel: View {
    let reach: Model.Reach

    var body: some View {
        switch reach {
        case .connecting: ProgressView()
        case .online: Label("Online", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case .refused: Label("Not paired", systemImage: "xmark.circle.fill").foregroundStyle(.red)
        case .split: Label("Split", systemImage: "arrow.triangle.branch").foregroundStyle(.orange)
        case .failed: Label("No answer", systemImage: "wifi.slash").foregroundStyle(.secondary)
        }
    }
}

struct RequestText: View {
    let waiting: Waiting

    var body: some View {
        HStack {
            // The words come from the computer, and not from this app.
            Text("\(waiting.gateway.name) says:").font(.subheadline.bold())
            Spacer()
            Text(timerInterval: .now...max(.now, waiting.request.ends))
                .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
        }
        Text(verbatim: waiting.request.text).textSelection(.enabled)
    }
}

struct RequestRow: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    @State var error: String?
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            RequestText(waiting: waiting)
            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            ApproveButton(busy: busy) {
                (busy, error) = (true, nil)
                Task {
                    do { try await model.approve(waiting) } catch is CancellationError {} catch { self.error = error.localizedDescription }
                    busy = false
                }
            }
        }
        .padding(.vertical, 4)
    }
}

struct ApproveButton: View {
    let busy: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Group {
                if busy { ProgressView() } else { Text("Approve with \(Model.biometry)") }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .disabled(busy)
    }
}

struct CodeImage: View {
    let text: String

    var body: some View {
        if let image {
            Image(decorative: image, scale: 1).interpolation(.none).resizable().scaledToFit()
                .frame(maxWidth: 360)
                .padding().background(.white) // a camera needs dark on light
                .frame(maxWidth: .infinity)
                .accessibilityLabel("QR code")
            #if targetEnvironment(simulator)
            Button("Copy the code") { UIPasteboard.general.string = text }
            #elseif SANDBOX
            Button("Copy the code") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            }
            #endif
        }
    }

    private var image: CGImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        return f.outputImage.flatMap { CIContext().createCGImage($0, from: $0.extent) }
    }
}

struct StartAgainView: View {
    @Environment(Model.self) private var model
    let problem: String

    var body: some View {
        ContentUnavailableView {
            Label("This device cannot approve", systemImage: "key.slash")
        } description: {
            Text(problem)
        } actions: {
            Button("Start again", role: .destructive) { model.startAgain() }
        }
    }
}
