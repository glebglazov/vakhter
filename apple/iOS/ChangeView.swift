import SwiftUI
import VakhterKit

/// The text of a change and the button that signs it.
struct ProposalView: View {
    let proposal: Proposal
    let sign: () async throws -> Void
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Section("What you approve") {
            ForEach(proposal.lines, id: \.self) { Text($0) }
            if proposal.lines.isEmpty { Text("Nothing changes on your list.") }
        }
        Section {
            ApproveButton(busy: busy) {
                (busy, error) = (true, nil)
                Task {
                    do { try await sign() } catch is CancellationError {} catch { self.error = error.localizedDescription }
                    busy = false
                }
            }
        } footer: {
            if let error { Text(error).foregroundStyle(.red) }
        }
    }
}

/// A change with nothing before or after it: to take something off, or to
/// repair a split.
struct ChangeView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let title: String
    let make: () throws -> Proposal

    var body: some View {
        Form {
            switch Result(catching: make) {
            case .success(let p):
                ProposalView(proposal: p) {
                    try await model.change(p)
                    dismiss()
                }
            case .failure(let e):
                Text(e.localizedDescription).foregroundStyle(.red)
            }
        }
        .navigationTitle(title)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
    }
}
