import ServiceManagement
import SwiftUI
import VakhterKit

struct MainView: View {
    @Environment(MacModel.self) private var model

    var body: some View {
        if let problem = model.problem {
            StartAgainView(problem: problem)
        } else if model.book == nil {
            JoinView()
        } else {
            ListView()
        }
    }
}

/// The app is on no roster yet: the code for the iPhone.
struct JoinView: View {
    @Environment(MacModel.self) private var model

    var body: some View {
        Form {
            switch model.joining {
            case .looking:
                ProgressView()
            case .unpaired:
                Section("First pair this Mac") {
                    Text("Your iPhone does not have this Mac on its list yet. Run this in a terminal, and scan the code there with the vakhter app on your iPhone:")
                    Text("sudo vakhter setup").font(.body.monospaced()).textSelection(.enabled)
                }
            case .code(let invite):
                Section {
                    CodeImage(text: invite.code)
                } header: {
                    Text("Scan this code with your iPhone")
                } footer: {
                    Text("In the vakhter app there, press “+”. Scan the code on the screen of this Mac, and not on a shared screen. After that, this Mac approves with \(Model.biometry).")
                }
            case .failed(let why):
                Text(why).foregroundStyle(.red)
            }
        }
        .formStyle(.grouped)
        .task { await model.join() }
    }
}

struct ListView: View {
    @Environment(MacModel.self) private var model
    @State private var atLogin = SMAppService.mainApp.status == .enabled
    @State private var error: String?
    @State private var repairs: SharedPolicy?

    var body: some View {
        // The sheet and the check are on the stack, for the details of a computer cover the list.
        NavigationStack { list }
            .task { await model.watchStates() }
            .sheet(isPresented: Binding { repairs != nil } set: { if !$0 { repairs = nil } }) {
                if let repairs {
                    RepairPolicySheet(other: repairs) { self.repairs = nil }
                }
            }
    }

    private var list: some View {
        Form {
            if let ends = model.ends, ends.timeIntervalSinceNow < Profile.warning {
                Label("This app stops on \(ends.formatted(date: .long, time: .omitted)). \(Profile.renewal)", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }
            Section("Waiting for you") {
                if model.waiting.isEmpty { Text("No request waits.").foregroundStyle(.secondary) }
                ForEach(model.waiting) { w in
                    LabeledContent {
                        Button("Read and approve") { model.openRequests(w.id) }
                    } label: {
                        if let ask = w.request.ask {
                            Text(verbatim: ask.work).lineLimit(2)
                            Text(verbatim: "\(ask.access) · \(w.gateway.name)")
                        } else {
                            Text(w.gateway.name)
                        }
                    }
                }
            }
            OpenSection()
            HistoryLink()
            Section {
                ForEach(model.book?.roster.gateways ?? [], id: \.name) { g in
                    ComputerRow(gateway: g, title: model.isHere(g) ? "\(g.name) (this Mac)" : g.name, reach: reach(g))
                }
                if refusedHere { Button("Start again", role: .destructive) { model.startAgain() } }
            } header: {
                Text("Computers")
            } footer: {
                if let at = model.checkedAt { CheckedText(at: "at \(at.formatted(date: .omitted, time: .shortened))") }
            }
            Section {
                ForEach(model.book?.roster.approvers ?? [], id: \.name) { a in
                    LabeledContent(a.name, value: a.name == model.book?.myName ? "This app" : a.kind == .phone ? "iPhone or iPad" : "Mac")
                }
            } header: {
                Text("Devices that approve")
            } footer: {
                VStack(alignment: .leading) {
                    if let v = model.book?.chain.newest {
                        Text("List version \(v.roster.version) (\(v.hash.description.prefix(12))). You change this list on your iPhone or iPad.")
                    }
                    PolicyVersionText()
                }
            }
            #if !SANDBOX
            Section {
                Toggle("Open vakhter at login", isOn: $atLogin)
                    .onChange(of: atLogin) { _, on in
                        do { on ? try SMAppService.mainApp.register() : try SMAppService.mainApp.unregister() } catch { self.error = error.localizedDescription }
                    }
                if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            }
            #endif
        }
        .formStyle(.grouped)
        .task(id: model.openTag) { await model.watchOpen() }
        .navigationDestination(for: Roster.Gateway.self) { g in ComputerView(gateway: g, reach: reach(g)) { repairs = $0 } }
    }

    /// The gateway of this Mac has the newest list, so when it refuses the app, a
    /// phone took the app off.
    private var refusedHere: Bool {
        model.book?.roster.gateways.contains { model.isHere($0) && model.reach[$0.name] == .refused } ?? false
    }

    private func reach(_ g: Roster.Gateway) -> Model.Reach { model.reach[g.name] ?? .connecting }
}

/// Signs a policy version that no computer asks for: the repair after a split,
/// or after a reset.
private struct RepairPolicySheet: View {
    @Environment(Model.self) private var model
    let other: SharedPolicy
    let done: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(model.book?.policy == nil ? "Approve the policy" : "Repair the policy").font(.headline)
            switch Result(catching: { try model.repair(other) }) {
            case .success(let c):
                ReadAndTouch(isOpen: true) {
                    RepairText(other: other, change: c)
                } approve: {
                    try await model.approve(repairing: other, c, key: $0)
                    done()
                }
                .id(c)
            case .failure(let e):
                Text(e.localizedDescription).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: done).keyboardShortcut(.cancelAction)
            }
        }
        .padding(16)
        .frame(width: 680)
    }
}
