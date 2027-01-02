import SwiftUI
import VakhterKit

/// All that this app knows about one computer, and how to repair it.
struct ComputerView: View {
    @Environment(PhoneModel.self) private var model
    let gateway: Roster.Gateway
    let reach: Model.Reach
    let repairList: (Chain) -> Void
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
        List {
            Section {
                HStack {
                    Text("Status")
                    Spacer()
                    if let status { StatusLabel(status: status) } else { ReachLabel(reach: reach) }
                }
                .alignmentGuide(.listRowSeparatorLeading) { _ in 0 }
                if let why = reach.why { note(why) }
                if case .split(let other) = reach { Button("Repair the list") { repairList(other) } }
                switch status {
                case .known(let s): ForEach(s.findings, id: \.self) { FindingRow(finding: $0) }
                case .unknown(let why, let warning):
                    if let warning { FindingRow(finding: warning) }
                    note("It gives no status. \(why)")
                case .checking, nil: EmptyView()
                }
                // What this app knows of a computer that is off is old.
                if case .online = reach {
                    if model.lastStates[gateway.name] == nil { ProgramNote(gateway: gateway) }
                    PolicyNote(gateway: gateway, showsBehind: false, repair: repairPolicy)
                }
            }
            if let last = model.lastStates[gateway.name] {
                Section {
                    ForEach(last.state.facts(names: model.book?.roster.gateways.map(\.name) ?? [], status: known(status)), id: \.self) { FactRow(fact: $0) }
                } header: {
                    if known(status) != nil { Text("What it has") } else { Text("Its last answer") }
                } footer: {
                    Text("Checked on \(last.at.formatted(date: .abbreviated, time: .shortened)). Pull down to check again.")
                }
            }
        }
        .navigationTitle(gateway.name)
        .navigationBarTitleDisplayMode(.inline)
        .refreshable { await Task { await model.checkNow() }.value }
    }

    /// Only a fresh answer: the rows of an old one get no marks.
    private func known(_ s: Model.Status?) -> ComputerStatus? { if case .known(let s) = s { s } else { nil } }

    private func note(_ text: String) -> some View { Text(text).font(.footnote).foregroundStyle(.secondary) }
}

/// What is not as it must be, with the command to copy.
private struct FindingRow: View {
    let finding: Finding

    var body: some View {
        Text(verbatim: finding.text).font(.subheadline).foregroundStyle(finding.settles ? .secondary : .primary).textSelection(.enabled)
        if let command = finding.command {
            Button("Copy the command", systemImage: "doc.on.doc") { UIPasteboard.general.string = command }.font(.subheadline)
        }
    }
}
