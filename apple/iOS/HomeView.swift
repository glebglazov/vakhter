import SwiftUI
import VakhterKit

struct HomeView: View {
    @Environment(Model.self) private var model
    @State private var sheet: Sheet?

    enum Sheet: Identifiable {
        case addComputer, addDevice
        case remove(String, (inout Roster) -> Void)
        case repair(Chain)

        var id: String {
            switch self {
            case .addComputer: "computer"
            case .addDevice: "device"
            case .remove(let name, _): "remove " + name
            case .repair: "repair"
            }
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if let ends = model.ends, ends.timeIntervalSinceNow < Profile.warning {
                    Label("This app stops on \(ends.formatted(date: .long, time: .omitted)). Install it again before that day.", systemImage: "exclamationmark.triangle")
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
                computers
                devices
            }
            .navigationTitle("vakhter")
            .toolbar {
                Menu("Add", systemImage: "plus") {
                    Button("Add a computer", systemImage: "desktopcomputer") { sheet = .addComputer }
                    Button("Add an iPhone or iPad", systemImage: "ipad.and.iphone") { sheet = .addDevice }
                }
            }
            .sheet(item: $sheet) { s in
                NavigationStack {
                    switch s {
                    case .addComputer: PairView()
                    case .addDevice: AddDeviceView()
                    case .remove(let name, let change):
                        ChangeView(title: "Take “\(name)” off") { try model.proposal(change) }
                    case .repair(let other):
                        ChangeView(title: "Repair the list") { try model.proposal(repairing: other) }
                    }
                }
            }
        }
    }

    private var requests: some View {
        // The computer takes a request away when its time ends.
        Section("Waiting for you") {
            if model.waiting.isEmpty {
                Text("No request waits.").foregroundStyle(.secondary)
            }
            ForEach(model.waiting) { RequestRow(waiting: $0) }
        }
    }

    private var computers: some View {
        Section("Computers") {
            ForEach(model.book?.roster.gateways ?? [], id: \.name) { g in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(g.name)
                        Spacer()
                        ReachLabel(reach: reach(g))
                    }
                    switch reach(g) {
                    case .refused:
                        note("It does not know this device. Run “sudo vakhter pair” there and scan the code again. If each computer says this, another device took this one off.")
                    case .failed(let why):
                        note(why)
                    case .split(let other):
                        note("Two devices changed the list at the same time.")
                        Button("Repair the list") { sheet = .repair(other) }
                    default:
                        EmptyView()
                    }
                }
                // Not .destructive: the list would take the row away before the approval.
                .swipeActions {
                    Button("Take off") { sheet = .remove(g.name) { $0.gateways.removeAll { $0 == g } } }.tint(.red)
                }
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
                    }
            }
        } header: {
            Text("Devices that approve")
        } footer: {
            if let v = model.book?.chain.newest { Text("List version \(v.roster.version) (\(v.hash.description.prefix(12)))") }
        }
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.secondary)
    }
}

struct DigitsSection: View {
    @Environment(Model.self) private var model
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

struct RequestRow: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                // The words come from the computer, and not from this app.
                Text("\(waiting.gateway.name) says:").font(.subheadline.bold())
                Spacer()
                Text(timerInterval: .now...max(.now, waiting.request.ends))
                    .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
            }
            Text(verbatim: waiting.request.text).textSelection(.enabled)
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
