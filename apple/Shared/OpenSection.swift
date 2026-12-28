import SwiftUI
import VakhterKit

/// What the owner gave and what still works, each with its “Close”. It is away
/// when nothing is open.
struct OpenSection: View {
    @Environment(Model.self) private var model

    var body: some View {
        if !model.open.isEmpty || !model.openProblems.isEmpty {
            Section {
                ForEach(model.open) { o in
                    NavigationLink { OpenView(open: o) } label: { OpenRow(open: o) }
                }
                ForEach(model.openProblems, id: \.gateway) { p in
                    Label("“\(p.gateway)” is missing here: \(p.why)", systemImage: "wifi.slash")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } header: {
                Text("Open accesses")
            } footer: {
                if !model.open.isEmpty { Text("After “Close”, the next call asks you again. AWS keys and SSH logins that a command has already stay good until they end.") }
            }
        }
    }
}

private struct OpenRow: View {
    let open: Model.Open

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: open.access.ask?.access ?? open.access.text.firstLine).lineLimit(2)
                Spacer()
                CloseButton(open: open).buttonStyle(.bordered).controlSize(.small)
            }
            if let ask = open.access.ask {
                Text(verbatim: ask.work).font(.subheadline).lineLimit(2)
                if !ask.reason.isEmpty { Text(verbatim: "“\(ask.reason)”").font(.footnote).italic().lineLimit(2) }
            }
            // The time that is left changes between two answers of the gateway.
            TimelineView(.periodic(from: .now, by: 15)) { t in
                Text(verbatim: open.summary(at: t.date)).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

private struct OpenView: View {
    @Environment(Model.self) private var model
    let open: Model.Open

    var body: some View {
        Form {
            Section {
                LabeledContent("Approved", value: Date(timeIntervalSince1970: TimeInterval(open.access.since)).formatted(date: .abbreviated, time: .standard))
                TimelineView(.periodic(from: .now, by: 15)) { t in LabeledContent("Open", value: open.access.left(at: t.date)) }
                LabeledContent("Used by", value: open.access.calls)
                LabeledContent("Computer", value: open.gateway.name)
                if model.open.contains(where: { $0.id == open.id }) {
                    CloseButton(open: open)
                } else {
                    Text("It is not open any more.").foregroundStyle(.secondary)
                }
            }
            Section("What you approved") {
                if let ask = open.access.ask {
                    VStack(alignment: .leading, spacing: 10) { AskCard(ask: ask) }
                } else {
                    Text(verbatim: open.access.text)
                }
            }
            .textSelection(.enabled)
        }
        .formStyle(.grouped)
        .navigationTitle("Open access")
    }
}

/// Asks for no face and no finger: it only takes away.
private struct CloseButton: View {
    @Environment(Model.self) private var model
    let open: Model.Open
    @State private var isRunning = false
    @State private var error: String?

    var body: some View {
        Button("Close") {
            isRunning = true
            Task {
                do { try await model.close(open) } catch { self.error = error.localizedDescription }
                isRunning = false
            }
        }
        .tint(.red)
        .disabled(isRunning)
        .alert("It is still open", isPresented: Binding { error != nil } set: { if !$0 { error = nil } }) {} message: {
            Text("“\(open.gateway.name)” did not close it: \(error ?? "")")
        }
    }
}

private extension Model.Open {
    func summary(at now: Date) -> String {
        [access.ask?.program, gateway.name, access.left(at: now), access.calls].compactMap { $0 }.joined(separator: " · ")
    }
}

private extension String {
    var firstLine: String { split(separator: "\n").first.map(String.init) ?? "" }
}
