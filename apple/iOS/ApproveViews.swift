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

    private func row(_ change: PolicyChange?) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            RequestText(waiting: waiting, change: change)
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
