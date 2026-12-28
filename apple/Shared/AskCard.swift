import SwiftUI
import VakhterKit

/// The facts of an ask in the order in which the owner decides: whose work, which
/// access, why, and which command. The command is whole, because the owner must
/// see all of what they approve.
struct AskCard: View {
    @Environment(Model.self) private var model
    let ask: Ask

    var body: some View {
        @Bindable var model = model
        Text(verbatim: ask.work).font(.headline)
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: ask.access)
                Text(verbatim: "\(ask.name) · \(ask.call)").font(.caption.monospaced()).foregroundStyle(.secondary)
            }
        } icon: {
            Image(systemName: icon).foregroundStyle(.tint)
        }
        if ask.reason.isEmpty {
            Text("No reason given.").foregroundStyle(.secondary)
        } else {
            Text(verbatim: "“\(ask.reason)”").italic()
        }
        if !ask.command.isEmpty { command }
        Text(claims).font(.caption).foregroundStyle(.secondary)
        DisclosureGroup("Details", isExpanded: $model.showsDetails) {
            VStack(alignment: .leading, spacing: 6) {
                detail("Caller in the policy", ask.caller)
                detail("Session", ask.session)
                detail("Ask rule", ask.rule)
            }
        }
        .font(.footnote)
    }

    private var command: some View {
        VStack(alignment: .leading, spacing: 6) {
            (Text(verbatim: String(ask.commandParts.program)).bold() + Text(verbatim: String(ask.commandParts.rest)))
                .font(.footnote.monospaced()).textSelection(.enabled)
            if ask.commandCut > 0 {
                Label("\(ask.commandCut) more characters are missing here", systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote.bold()).foregroundStyle(.orange)
            }
            if !ask.folder.isEmpty {
                Text(verbatim: "in \(ask.folder)").font(.caption.monospaced()).foregroundStyle(.secondary)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
    }

    /// Which of the facts come from the side that asks.
    private var claims: String {
        ask.commandSeen
            ? "The computer read the command itself. The name, the reason and the folder come from the side that asks, and nobody checked them."
            : "The name, the reason, the folder and the command come from the side that asks. Nobody checked them."
    }

    private var icon: String {
        switch ask.kind {
        case "ssh": "terminal"
        case "aws": "cloud"
        default: "key"
        }
    }

    @ViewBuilder private func detail(_ name: String, _ value: String) -> some View {
        if !value.isEmpty {
            VStack(alignment: .leading) {
                Text(name).foregroundStyle(.secondary)
                Text(verbatim: value).monospaced().textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
