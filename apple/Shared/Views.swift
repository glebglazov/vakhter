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

extension Model.Reach {
    /// Why this app cannot use the answer of the computer.
    var why: String? {
        switch self {
        case .connecting, .online: nil
        #if os(macOS)
        case .refused: "It does not know this app. If this Mac says it, a phone took the app off the list: start again and scan the new code."
        case .split: "Two devices changed the list at the same time. Repair it on your iPhone."
        #else
        case .refused: "It does not know this device. Run “sudo vakhter reset” there and scan the code again. If each computer says this, another device took this one off."
        case .split: "Two devices changed the list at the same time."
        #endif
        case .failed(let why): why
        }
    }
}

/// If a computer that answers is up to date.
struct StatusLabel: View {
    let status: Model.Status

    var body: some View {
        switch status {
        case .checking(.some), .unknown(_, .some): needsYou
        case .checking: ProgressView()
        case .unknown: Label("No answer", systemImage: "questionmark.circle").foregroundStyle(.secondary)
        case .known(let s):
            switch s.kind {
            case .upToDate: Label("Up to date", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            case .needsYou: needsYou
            case .updating: Label("Updating", systemImage: "arrow.triangle.2.circlepath").foregroundStyle(.secondary)
            }
        }
    }

    private var needsYou: some View { Label("Needs you", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
}

/// One line of the details of a computer, with its mark.
struct FactRow: View {
    let fact: ComputerFact

    var body: some View {
        LabeledContent {
            Text(verbatim: fact.value)
        } label: {
            Label { Text(fact.name) } icon: {
                switch fact.mark {
                case .upToDate?: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green).accessibilityLabel("Up to date")
                case .needsYou?: Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).accessibilityLabel("Needs you")
                case .updating?: Image(systemName: "arrow.triangle.2.circlepath").foregroundStyle(.secondary).accessibilityLabel("Updating")
                case nil: Image(systemName: "questionmark.circle").foregroundStyle(.secondary).accessibilityLabel("Not known now")
                }
            }
        }
    }
}

/// Why a computer is not up to date, in one line.
struct StatusNote: View {
    let status: Model.Status

    var body: some View {
        switch status {
        case .checking(let warning?), .unknown(_, let warning?): Text(verbatim: warning.text).font(.footnote)
        case .checking: EmptyView()
        case .unknown(let why, nil): Text(why).font(.footnote).foregroundStyle(.secondary)
        case .known(let s):
            if let line = s.summary { Text(verbatim: line).font(.footnote).foregroundStyle(s.kind == .needsYou ? .primary : .secondary) }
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

/// The code that the terminal shows too.
struct CodeText: View {
    let code: String

    var body: some View {
        LabeledContent("Code") {
            Text(verbatim: code.split(4)).font(.body.monospaced().bold()).textSelection(.enabled)
        }
        Text("Compare the code with the one in the terminal. If it is another one, do not approve.").font(.footnote).foregroundStyle(.secondary)
    }
}

/// A release that waits for a signature, in the words of this app.
struct ReleaseChangeText: View {
    let change: ReleaseChange
    var showsCode = true // a batch has one code for all its parts

    var body: some View {
        let c = change.content
        Text("Install vakhter release \(change.body.number) on every computer").font(.subheadline.bold())
        if showsCode { CodeText(code: c.code) }
        Text(verbatim: "Commit \(c.commit.prefix(12)) of \(c.date.formatted(date: .abbreviated, time: .shortened))").font(.footnote)
        ForEach(Array(change.changes.enumerated()), id: \.offset) { Text(verbatim: "• " + $1).font(.footnote) }
        ForEach(c.targets, id: \.self) { t in
            Text(verbatim: "\(t), \(c.files[t]!.size.formatted(.byteCount(style: .file))), \(c.files[t]!.hash.description.prefix(16))")
                .font(.caption.monospaced()).foregroundStyle(.secondary)
        }
        if change.body.prev?.count == 2 {
            Text("Two releases are in use now. This one replaces both.").font(.footnote).foregroundStyle(.orange)
        }
    }
}

/// A send of secrets that waits for a signature, in the words of this app.
struct SendChangeText: View {
    let change: SendChange

    var body: some View {
        Text("Send secrets to \(change.names)").font(.subheadline.bold())
        ForEach(change.receivers, id: \.name) { r in
            DisclosureGroup("\(r.name) gets \(r.secrets.count == 1 ? "1 secret" : "\(r.secrets.count) secrets")") {
                ForEach(r.secrets, id: \.self) { Text(verbatim: $0).font(.caption.monospaced()).frame(maxWidth: .infinity, alignment: .leading) }
            }
            .font(.footnote)
        }
        Text("Each computer takes them once, until \(change.ends.formatted(date: .abbreviated, time: .shortened)). One that is off gets them when it is back.")
            .font(.footnote).foregroundStyle(.secondary)
    }
}

extension String {
    /// In groups that a person can compare.
    func split(_ n: Int) -> String {
        stride(from: 0, to: count, by: n).map { String(dropFirst($0).prefix(n)) }.joined(separator: " ")
    }
}

/// The program of one computer, and how the last release ended there.
struct ProgramNote: View {
    @Environment(Model.self) private var model
    let gateway: Roster.Gateway

    var body: some View {
        if let p = model.program(of: gateway) {
            Text(p.title(newest: model.newestProgram)).font(.footnote).foregroundStyle(.secondary)
            if let note = p.note { Text(note).font(.footnote).foregroundStyle(.orange) }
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
        case nil, .same, .behind: EmptyView() // a finding says it
        case .unsigned: note("No app signed its policy yet.")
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

/// What the owner reads before a repair of the policy.
struct RepairText: View {
    @Environment(Model.self) private var model
    let other: SharedPolicy
    let change: PolicyChange

    var body: some View {
        if let mine = model.book?.policy {
            Text("Each computer gets the files of version \(mine.newest.number) of this device. This changes where version \(other.newest.number) runs:")
        } else {
            Text("The policy stays as it is, and this device signs it. Read all of it: after this, it is what you approved.")
        }
        PolicyChangeText(change: change)
    }
}

/// If a command waits for the tap now, so the owner knows what a late tap does.
struct WaitText: View {
    let wait: RequestWait

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(wait.words)
                if let last = wait.lastTry { Text("Last try at \(last.formatted(date: .omitted, time: .shortened))") }
            }
        } icon: {
            Image(systemName: wait.calls > 0 ? "hourglass" : "clock.arrow.circlepath")
        }
        .font(.footnote)
        .foregroundStyle(wait.calls > 0 ? AnyShapeStyle(.primary) : AnyShapeStyle(.secondary))
    }
}

/// `change` is what the request asks, when the app has its own words for it; nil: it
/// asks for something else.
struct RequestText: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    let change: Change?

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            if let ask = waiting.request.ask {
                Text(verbatim: "\(ask.program) · \(waiting.gateway.name)").font(.subheadline).foregroundStyle(.secondary)
            } else {
                // The words come from the computer, and not from this app.
                Text(change == nil ? "\(waiting.gateway.name) says:" : "\(waiting.gateway.name) asks for:").font(.subheadline.bold())
            }
            Spacer()
            Text(timerInterval: .now...max(.now, waiting.request.ends))
                .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
        }
        if let wait = waiting.request.wait { WaitText(wait: wait) }
        switch change {
        case .release(let change):
            ReleaseChangeText(change: change)
        case .send(let change):
            SendChangeText(change: change)
        case .policy(let change):
            policyText(change)
        case .batch(let change):
            Text("One touch approves all of this").font(.headline)
            CodeText(code: change.code)
            if let release = change.release {
                Divider()
                ReleaseChangeText(change: release, showsCode: false)
            }
            if let policy = change.policy {
                Divider()
                policyText(policy)
            }
            if let send = change.send {
                Divider()
                SendChangeText(change: send)
            }
            if let load = change.load {
                Divider()
                Text("\(waiting.gateway.name) says:").font(.subheadline.bold())
                Text(verbatim: load).font(.footnote).textSelection(.enabled)
            }
            if let by = waiting.request.batch?.askedBy { Text(verbatim: by).font(.caption).foregroundStyle(.secondary) }
        case nil:
            if let ask = waiting.request.ask {
                AskCard(ask: ask)
                Text(ask.gives).font(.footnote)
            } else if !waiting.request.isChange {
                Text(verbatim: waiting.request.text).textSelection(.enabled)
            }
        }
    }

    @ViewBuilder private func policyText(_ change: PolicyChange) -> some View {
        PolicyChangeText(change: change)
        if let here = waiting.request.policyOffer?.here, !here.isEmpty {
            Text("\(waiting.gateway.name) says:").font(.subheadline.bold())
            DiffText(lines: here)
        }
        // A removal that applied at once can come back with this version.
        ForEach(model.book?.roster.gateways.filter { !model.local($0).isEmpty } ?? [], id: \.name) { g in
            Text("\(g.name) runs this alone now. The files above replace it, so what it took away comes back if they have it:")
                .font(.footnote).foregroundStyle(.orange)
            DiffText(lines: model.local(g))
        }
    }
}

/// In place of the approval, when the app cannot show what it would sign.
struct NoChangeText: View {
    let error: any Error

    var body: some View {
        Text("This app cannot show the change, so it cannot approve it: \(error.localizedDescription)").foregroundStyle(.red)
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
