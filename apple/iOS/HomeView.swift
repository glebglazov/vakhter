import SwiftUI
import VakhterKit

struct HomeView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.scenePhase) private var phase
    @State private var sheet: Sheet?

    enum Sheet: Identifiable {
        case add
        case remove(String, (inout Roster) -> Void)
        case rename(Roster.Approver)
        case repair(Chain)
        case repairPolicy(SharedPolicy)
        case certificates

        var id: String {
            switch self {
            case .add: "add"
            case .remove(let name, _): "remove " + name
            case .rename(let a): "rename " + a.name
            case .repair: "repair"
            case .repairPolicy(let p): "policy \(p.newest.hash)"
            case .certificates: "certificates"
            }
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if let ends = model.ends, ends.timeIntervalSinceNow < Profile.warning {
                    Label("This app stops on \(ends.formatted(date: .long, time: .omitted)). \(Profile.renewal)", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
                if let why = model.noNotices {
                    Section {
                        Label(why, systemImage: "bell.slash").foregroundStyle(.secondary)
                        Link("Open Settings", destination: URL(string: UIApplication.openNotificationSettingsURLString)!)
                    }
                }
                if let digits = model.digits { DigitsSection(gateway: digits.gateway, digits: digits.text) }
                requests
                certificates
                OpenSection()
                HistoryLink()
                computers
                devices
            }
            .navigationTitle("vakhter")
            .task(id: model.openTag) { await model.watchOpen() }
            // The owner opens the list when the app comes back, too.
            .task(id: phase == .background) { if phase != .background { await model.watchStates() } }
            // Its own task: a change of the list must not cancel the check.
            .refreshable { await Task { await model.checkNow() }.value }
            .toolbar {
                Button("Add", systemImage: "plus") { sheet = .add }
            }
            .sheet(item: $sheet) { s in
                NavigationStack {
                    switch s {
                    case .add: AddView()
                    case .remove(let name, let change):
                        ChangeView(title: "Take “\(name)” off") { try model.proposal(change) }
                    case .rename(let a): RenameView(device: a)
                    case .repair(let other):
                        ChangeView(title: "Repair the list") { try model.proposal(repairing: other) }
                    case .repairPolicy(let other):
                        RepairPolicyView(other: other) { sheet = nil }
                    case .certificates: CAView()
                    }
                }
            }
        }
    }

    private var requests: some View {
        Section("Waiting for you") {
            if model.waiting.isEmpty {
                Text("No request waits.").foregroundStyle(.secondary)
            }
            ForEach(model.waiting) { RequestRow(waiting: $0) }
        }
    }

    /// Shows only while something is left to sign.
    @ViewBuilder private var certificates: some View {
        switch Result(catching: { try model.caChange() }) {
        case .success(nil): EmptyView()
        case .success(let change?):
            Section("Certificates") {
                Text(change.root == nil
                    ? "Sign the certificates of your computers with this device. Then a new host needs only your approval, and no new trust on a Mac."
                    : "A computer needs a new certificate. Calls to some hosts can fail there until you sign it.")
                Button("Sign the certificates") { sheet = .certificates }
            }
        case .failure(let e):
            Section("Certificates") { Text(e.localizedDescription).foregroundStyle(.red) }
        }
    }

    private func hasFindings(_ s: Model.Status?) -> Bool { if case .known(let s) = s { !s.findings.isEmpty } else { false } }

    private var computers: some View {
        let statuses = model.statuses
        return Section {
            ForEach(model.book?.roster.gateways ?? [], id: \.name) { g in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(g.name)
                        Spacer()
                        if let status = statuses[g.name] { StatusLabel(status: status) } else { ReachLabel(reach: reach(g)) }
                    }
                    switch reach(g) {
                    case .refused:
                        note("It does not know this device. Run “sudo vakhter reset” there and scan the code again. If each computer says this, another device took this one off.")
                    case .failed(let why):
                        note(why)
                    case .split(let other):
                        note("Two devices changed the list at the same time.")
                        Button("Repair the list") { sheet = .repair(other) }
                    default:
                        if let status = statuses[g.name] { StatusNote(status: status) }
                        ProgramNote(gateway: g, showsNote: !hasFindings(statuses[g.name]))
                        PolicyNote(gateway: g, showsBehind: false) { sheet = .repairPolicy($0) }
                    }
                }
                // Not .destructive: the list would take the row away before the approval.
                .swipeActions {
                    Button("Take off") { sheet = .remove(g.name) { $0.gateways.removeAll { $0 == g } } }.tint(.red)
                }
            }
        } header: {
            Text("Computers")
        } footer: {
            if let at = model.checkedAt {
                Text("Checked at \(at.formatted(date: .omitted, time: .shortened)). Pull down to check again.")
            }
        }
    }

    /// While the owner types the digits, a refusal is no fault.
    private func reach(_ g: Roster.Gateway) -> Model.Reach {
        let r = model.reach[g.name] ?? .connecting
        return r == .refused && model.digits?.gateway == g.name ? .connecting : r
    }

    private var devices: some View {
        Section {
            ForEach(model.book?.roster.approvers ?? [], id: \.name) { a in
                LabeledContent(a.name, value: a.name == model.book?.myName ? "This device" : a.kind == .phone ? "" : "Mac")
                    .swipeActions {
                        if a.name != model.book?.myName {
                            Button("Take off") { sheet = .remove(a.name) { $0.approvers.removeAll { $0 == a } } }.tint(.red)
                        }
                        // A Mac app has the name of its computer.
                        if a.kind == .phone { Button("Rename") { sheet = .rename(a) }.tint(.blue) }
                    }
            }
        } header: {
            Text("Devices that approve")
        } footer: {
            VStack(alignment: .leading) {
                Text("Swipe a device to the left to rename it or take it off.")
                if let root = model.root {
                    Text("Code of this device for “vakhter ca trust”: \(Text(verbatim: root.code.split(4)).font(.footnote.monospaced().bold()))")
                }
                if let v = model.book?.chain.newest { Text("List version \(v.roster.version) (\(v.hash.description.prefix(12)))") }
                PolicyVersionText()
            }
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.secondary)
    }
}

struct DigitsSection: View {
    @Environment(PhoneModel.self) private var model
    let gateway: String
    let digits: String

    var body: some View {
        Section {
            Text("Type these digits on “\(gateway)”:")
            Text(digits.prefix(3) + " " + digits.suffix(3))
                .font(.system(size: 52, weight: .bold, design: .rounded).monospacedDigit())
                .frame(maxWidth: .infinity)
                .accessibilityIdentifier("digits")
            Button("Hide") { model.digits = nil }
        } footer: {
            Text("Type them only at the computer where you run the command. Tell them to nobody.")
        }
    }
}
