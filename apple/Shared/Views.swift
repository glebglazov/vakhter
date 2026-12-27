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

/// Lines of a diff, whole and in the order of the files. The first letter says
/// what a line is; the color only repeats it.
struct DiffText: View {
    let lines: [String]

    var body: some View {
        Text(lines.reduce(into: AttributedString()) { out, line in
            var l = AttributedString(line + "\n")
            if line.hasPrefix("+++ ") || line.hasPrefix("--- ") {
                l.inlinePresentationIntent = .stronglyEmphasized
            } else if line.hasPrefix("+") {
                l.foregroundColor = .green
            } else if line.hasPrefix("-") {
                l.foregroundColor = .red
            } else if line.hasPrefix("@@") {
                l.foregroundColor = .secondary
            }
            out += l
        })
        .font(.footnote.monospaced())
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A policy version that waits for a signature, in the words of this app.
struct PolicyChangeText: View {
    let change: PolicyChange

    var body: some View {
        Text("Policy version \(change.body.version), for each computer").font(.subheadline.bold())
        Group {
            if let since = change.since {
                Text(change.lines.isEmpty ? "The files are the same as those of version \(since)." : "What changes from version \(since):")
            } else {
                Text("This device has no earlier version, so these are all files:")
            }
        }
        .font(.footnote).foregroundStyle(.secondary)
        if !change.lines.isEmpty { DiffText(lines: change.lines) }
        if change.body.prev?.count == 2 {
            Text("Two versions are in use now. This one replaces both.").font(.footnote).foregroundStyle(.orange)
        }
    }
}

/// The policy of one computer, when there is something to say about it.
struct PolicyNote: View {
    @Environment(Model.self) private var model
    let gateway: Roster.Gateway
    let repair: (SharedPolicy) -> Void

    var body: some View {
        switch model.policy(of: gateway) {
        case nil, .same: EmptyView()
        case .unsigned: note("No app signed its policy yet.")
        case .behind(let n): note("It runs policy version \(n), and not the newest one yet.")
        case .failed(let why): note("Its policy: \(why)")
        case .stray(let p):
            note(model.book?.policy == nil
                ? "It runs policy version \(p.newest.number) of an app that is not on your list. Read it and approve it here."
                : model.isOurs(p)
                ? "It runs policy version \(p.newest.number), which does not fit the policy of this device. Your next approval replaces it."
                : "It shows policy version \(p.newest.number), which no device on your list signed. Somebody may have taken over this computer. Repair it only if you know the reason.")
            Button(model.book?.policy == nil ? "Read the policy" : "Repair the policy") { repair(p) }
        }
        if !model.local(gateway).isEmpty {
            DisclosureGroup("Runs only here, until the next policy version") { DiffText(lines: model.local(gateway)) }
                .font(.footnote)
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.secondary)
    }
}

/// The policy version that this device knows, for the end of the list.
struct PolicyVersionText: View {
    @Environment(Model.self) private var model

    var body: some View {
        if let v = model.book?.policy?.newest {
            Text("Policy version \(v.number) (files \(v.body.files.description.prefix(12)))")
        }
    }
}

/// Signs a policy version that no computer asks for: the repair after a split,
/// or after pair --replace.
struct RepairPolicyView: View {
    @Environment(Model.self) private var model
    let other: SharedPolicy
    let done: () -> Void
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Form {
            switch Result(catching: { try model.repair(other) }) {
            case .success(let c):
                Section {
                    if let mine = model.book?.policy {
                        Text("Each computer gets the files of version \(mine.newest.number) of this device. This changes where version \(other.newest.number) runs:")
                    } else {
                        Text("The policy stays as it is, and this device signs it. Read all of it: after this, it is what you approved.")
                    }
                    PolicyChangeText(change: c)
                }
                Section {
                    ApproveButton(busy: busy) {
                        (busy, error) = (true, nil)
                        Task {
                            do {
                                try await model.approve(repairing: other, c)
                                done()
                            } catch is CancellationError {} catch { self.error = error.localizedDescription }
                            busy = false
                        }
                    }
                } footer: {
                    if let error { Text(error).foregroundStyle(.red) }
                }
            case .failure(let e):
                Text(e.localizedDescription).foregroundStyle(.red)
            }
        }
        .navigationTitle(model.book?.policy == nil ? "Approve the policy" : "Repair the policy")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: done) } }
    }
}

/// `change` is the policy version that the request asks for; nil: it asks for
/// something else.
struct RequestText: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    let change: PolicyChange?

    var body: some View {
        HStack {
            // The words come from the computer, and not from this app.
            Text(change == nil ? "\(waiting.gateway.name) says:" : "\(waiting.gateway.name) asks for:").font(.subheadline.bold())
            Spacer()
            Text(timerInterval: .now...max(.now, waiting.request.ends))
                .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
        }
        if let change {
            PolicyChangeText(change: change)
            if let here = waiting.request.policy?.here, !here.isEmpty {
                Text("\(waiting.gateway.name) says:").font(.subheadline.bold())
                DiffText(lines: here)
            }
            // A removal that applied at once can come back with this version.
            ForEach(model.book?.roster.gateways.filter { !model.local($0).isEmpty } ?? [], id: \.name) { g in
                Text("\(g.name) runs this alone now. The files above replace it, so what it took away comes back if they have it:")
                    .font(.footnote).foregroundStyle(.orange)
                DiffText(lines: model.local(g))
            }
        } else if waiting.request.policy == nil {
            Text(verbatim: waiting.request.text).textSelection(.enabled)
        }
    }
}

struct RequestRow: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    @State var error: String?
    @State private var busy = false

    var body: some View {
        switch Result(catching: { try model.change(for: waiting) }) {
        case .success(let change): row(change)
        case .failure(let e):
            VStack(alignment: .leading, spacing: 10) {
                RequestText(waiting: waiting, change: nil)
                Text("This app cannot show the policy change, so it cannot approve it: \(e.localizedDescription)").foregroundStyle(.red)
            }
        }
    }

    private func row(_ change: PolicyChange?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            RequestText(waiting: waiting, change: change)
            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            ApproveButton(busy: busy) {
                (busy, error) = (true, nil)
                Task {
                    do { try await model.approve(waiting, change) } catch is CancellationError {} catch { self.error = error.localizedDescription }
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
