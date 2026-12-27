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
            NavigationStack { ListView() }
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
        Form {
            if let ends = model.ends, ends.timeIntervalSinceNow < Profile.warning {
                Label("This app stops on \(ends.formatted(date: .long, time: .omitted)). Install it again before that day.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
            }
            Section("Waiting for you") {
                if model.waiting.isEmpty { Text("No request waits.").foregroundStyle(.secondary) }
                ForEach(model.waiting) { RequestRow(waiting: $0) }
            }
            HistoryLink()
            Section("Computers") {
                ForEach(model.book?.roster.gateways ?? [], id: \.name) { g in
                    let reach = model.reach[g.name] ?? .connecting
                    VStack(alignment: .leading, spacing: 4) {
                        LabeledContent(model.isHere(g) ? "\(g.name) (this Mac)" : g.name) { ReachLabel(reach: reach) }
                        if let note = note(reach) { Text(note).font(.footnote).foregroundStyle(.secondary) }
                        PolicyNote(gateway: g) { repairs = $0 }
                    }
                }
                if refusedHere { Button("Start again", role: .destructive) { model.startAgain() } }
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
        .sheet(isPresented: Binding { repairs != nil } set: { if !$0 { repairs = nil } }) {
            if let repairs {
                RepairPolicyView(other: repairs) { self.repairs = nil }
                    .formStyle(.grouped)
                    .frame(width: 680, height: 560)
            }
        }
    }

    /// The gateway of this Mac has the newest list, so when it refuses the app, a
    /// phone took the app off.
    private var refusedHere: Bool {
        model.book?.roster.gateways.contains { model.isHere($0) && model.reach[$0.name] == .refused } ?? false
    }

    private func note(_ reach: Model.Reach) -> String? {
        switch reach {
        case .refused: "It does not know this app. If this Mac says it, a phone took the app off the list: start again and scan the new code."
        case .failed(let why): why
        case .split: "Two devices changed the list at the same time. Repair it on your iPhone."
        default: nil
        }
    }
}
