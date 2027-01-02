import SwiftUI
import VakhterKit

/// One computer in the list: how it is, and why in one line. A click opens the details.
struct ComputerRow: View {
    @Environment(Model.self) private var model
    let gateway: Roster.Gateway
    let title: String
    let reach: Model.Reach

    var body: some View {
        let status = model.statuses[gateway.name]
        NavigationLink(value: gateway) {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(title)
                    Spacer()
                    if let status { StatusLabel(status: status) } else { ReachLabel(reach: reach) }
                }
                if let why = reach.why {
                    Text(why).font(.footnote).foregroundStyle(.secondary)
                } else if let status {
                    StatusNote(status: status)
                }
            }
            .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
        }
    }
}

/// When the app checked, and how to check again.
struct CheckedText: View {
    @Environment(Model.self) private var model
    let at: String
    #if os(macOS)
    @State private var waits = false
    #endif

    var body: some View {
        #if os(macOS)
        HStack {
            Text("Checked \(at).")
            // While secrets differ, each compare is a wrong code, and ten in a minute warn of an attack.
            Button("Check again") {
                waits = true
                Task {
                    await model.checkNow()
                    try? await Task.sleep(for: .seconds(10))
                    waits = false
                }
            }
            .buttonStyle(.link).disabled(waits)
        }
        #else
        Text("Checked \(at). Pull down to check again.")
        #endif
    }
}

/// All that this app knows about one computer, and how to repair it.
struct ComputerView: View {
    @Environment(Model.self) private var model
    let gateway: Roster.Gateway
    let reach: Model.Reach
    /// nil: this app cannot repair the list.
    var repairList: ((Chain) -> Void)?
    let repairPolicy: (SharedPolicy) -> Void

    var body: some View {
        if model.book?.roster.gateways.contains(gateway) ?? false {
            details
        } else {
            ContentUnavailableView("“\(gateway.name)” is not on your list", systemImage: "desktopcomputer.trianglebadge.exclamationmark")
        }
    }

    @ViewBuilder private var details: some View {
        let status = model.statuses[gateway.name]
        Form {
            Section {
                HStack {
                    Text("Status")
                    Spacer()
                    if let status { StatusLabel(status: status) } else { ReachLabel(reach: reach) }
                }
                .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
                if let why = reach.why { note(why) }
                if case .split(let other) = reach, let repairList { Button("Repair the list") { repairList(other) } }
                switch status {
                case .known(let s): ForEach(s.findings, id: \.self) { FindingRow(finding: $0) }
                case .unknown(let why, let warning):
                    if let warning { FindingRow(finding: warning) }
                    note("It gives no status. \(why)")
                case .checking(let warning): if let warning { FindingRow(finding: warning) }
                case nil: EmptyView()
                }
                // What this app knows of a computer that is off is old.
                if case .online = reach {
                    if model.lastStates[gateway.name] == nil { ProgramNote(gateway: gateway) }
                    PolicyNote(gateway: gateway, repair: repairPolicy)
                }
            }
            if let last = model.lastStates[gateway.name] {
                Section {
                    ForEach(last.state.facts(names: model.book?.roster.gateways.map(\.name) ?? [], status: known(status)), id: \.self) { FactRow(fact: $0) }
                } header: {
                    if known(status) != nil { Text("What it has") } else { Text("Its last answer") }
                } footer: {
                    CheckedText(at: "on \(last.at.formatted(date: .abbreviated, time: .shortened))")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(gateway.name)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await Task { await model.checkNow() }.value }
        #endif
    }

    /// Only a fresh answer: the rows of an old one get no marks.
    private func known(_ s: Model.Status?) -> ComputerStatus? { if case .known(let s) = s { s } else { nil } }

    private func note(_ text: String) -> some View { Text(text).font(.footnote).foregroundStyle(.secondary) }
}

@MainActor private func copy(_ text: String) {
    #if os(macOS)
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
    #else
    UIPasteboard.general.string = text
    #endif
}

/// What is not as it must be, with the command to copy.
private struct FindingRow: View {
    let finding: Finding

    var body: some View {
        Text(verbatim: finding.text).font(.subheadline).foregroundStyle(finding.settles ? .secondary : .primary).textSelection(.enabled)
        if let command = finding.command {
            Button("Copy the command", systemImage: "doc.on.doc") { copy(command) }.font(.subheadline)
        }
    }
}
