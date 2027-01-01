import SwiftUI
import VakhterKit

struct RequestRow: View {
    @Environment(Model.self) private var model
    let waiting: Waiting
    @State private var error: String?
    @State private var busy = false

    var body: some View {
        switch Result(catching: { try model.change(for: waiting) }) {
        case .success(let change): row(change)
        case .failure(let e):
            VStack(alignment: .leading, spacing: 10) {
                RequestText(waiting: waiting, change: nil)
                NoChangeText(error: e)
            }
        }
    }

    private func row(_ change: Change?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            RequestText(waiting: waiting, change: change)
            if case .policy(let c) = change, !(waiting.request.policy?.cas ?? []).isEmpty {
                switch Result(catching: { try model.caChange(for: waiting, c) }) {
                case .success(let cas): if let cas { CAText(change: cas) }
                case .failure(let e): Text(e.localizedDescription).font(.footnote).foregroundStyle(.red)
                }
            }
            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            ApproveButton(busy: busy, title: waiting.request.ask?.approve) {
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

/// What the touch signs for the hosts of the tools.
struct CAText: View {
    let change: CAChange

    var body: some View {
        if change.root == nil {
            Text("Makes the root certificate of this device. Then run “vakhter ca trust” once on each Mac.").font(.footnote)
        }
        ForEach(change.cas, id: \.gateway) { ca in
            DisclosureGroup("Signs the certificate of \(ca.gateway) for \(ca.hosts.count == 1 ? "1 host" : "\(ca.hosts.count) hosts")") {
                ForEach(ca.hosts, id: \.self) { Text(verbatim: $0).font(.caption.monospaced()) }
            }
            .font(.footnote)
        }
    }
}

/// Signs the root of this device and the CAs that the gateways need, when no policy
/// change waits for them: the first time, and after another device left the list.
struct CAView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Form {
            switch Result(catching: { try model.caChange() }) {
            case .success(let change?):
                Section("What you approve") { CAText(change: change) }
                Section {
                    ApproveButton(busy: busy) {
                        (busy, error) = (true, nil)
                        Task {
                            do {
                                try await model.approve(change)
                                dismiss()
                            } catch is CancellationError {} catch { self.error = error.localizedDescription }
                            busy = false
                        }
                    }
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                        if let error { Text(error).foregroundStyle(.red) }
                        Text("A Mac uses its new certificate after “vakhter ca trust”, and a Linux computer uses it at once. Then restart the programs that run there, one time.")
                    }
                }
            case .success(nil):
                Text("Nothing is left to sign.")
            case .failure(let e):
                Text(e.localizedDescription).foregroundStyle(.red)
            }
        }
        .navigationTitle("Certificates")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
    }
}

struct ApproveButton: View {
    let busy: Bool
    var title: String? // nil: it names only the sensor
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Group {
                if busy { ProgressView() } else { Text(title ?? "Approve with \(Model.biometry)").multilineTextAlignment(.center) }
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .disabled(busy)
    }
}

/// Signs a policy version that no computer asks for: the repair after a split,
/// or after a reset.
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
                    RepairText(other: other, change: c)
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
