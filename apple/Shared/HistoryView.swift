import SwiftUI
import VakhterKit

struct HistoryLink: View {
    var body: some View {
        Section {
            NavigationLink { HistoryView() } label: { Label("History", systemImage: "clock.arrow.circlepath") }
        }
    }
}

/// What each computer asked, and how it ended. The app keeps none of it, so a
/// computer that does not answer is missing, and the view says so.
struct HistoryView: View {
    @Environment(Model.self) private var model
    @State private var search = ""
    @State private var answers: [String: Result<[Past], any Error>] = [:] // by gateway name

    private var gateways: [Roster.Gateway] { model.book?.roster.gateways ?? [] }

    var body: some View {
        let days = days
        List {
            ForEach(gateways, id: \.name) { g in
                if case .failure(let e) = answers[g.name] {
                    Label("“\(g.name)” is missing here: \(e.localizedDescription)", systemImage: "wifi.slash")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            ForEach(days, id: \.day) { d in
                Section(d.day.formatted(date: .abbreviated, time: .omitted)) {
                    ForEach(d.entries) { e in
                        NavigationLink { PastView(entry: e) } label: { PastRow(entry: e) }
                    }
                }
            }
            if answers.count < gateways.count {
                ProgressView().frame(maxWidth: .infinity)
            } else if days.isEmpty, !search.isEmpty {
                ContentUnavailableView.search(text: search)
            } else if days.isEmpty {
                Text("No approval yet. The history starts when a computer gets its new vakhter.").foregroundStyle(.secondary)
            }
        }
        .navigationTitle("History")
        .searchable(text: $search, prompt: "Work, access or command")
        .refreshable { await load() }
        // A request that ends changes the history.
        .task(id: model.waiting.map(\.id)) { await load() }
        #if os(macOS)
        .toolbar { Button("Load again", systemImage: "arrow.clockwise") { Task { await load() } } }
        #endif
    }

    private var days: [(day: Date, entries: [PastEntry])] {
        let all = PastEntry.join(answers.compactMapValues { try? $0.get() }).filter { $0.past.fits(search) }
        return Dictionary(grouping: all) { Calendar.current.startOfDay(for: $0.past.date) }
            .map { (day: $0.key, entries: $0.value) }
            .sorted { $0.day > $1.day }
    }

    /// Asks each computer at the same time. The children give no value to the
    /// group: Swift 6.4 breaks a group of these results in a Release build, and
    /// the app then waits for ever or crashes.
    private func load() async {
        await withTaskGroup(of: Void.self) { group in
            for g in gateways { group.addTask { await load(g) } }
        }
    }

    private func load(_ g: Roster.Gateway) async {
        let answer: Result<[Past], any Error>
        do { answer = .success(try await model.client(of: g).history()) } catch { answer = .failure(error) }
        if Task.isCancelled { return } // the call then fails, which says nothing
        answers[g.name] = answer
    }
}

private struct PastRow: View {
    let entry: PastEntry

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: entry.past.icon).foregroundStyle(entry.past.color)
            VStack(alignment: .leading, spacing: 2) {
                if let ask = entry.past.ask {
                    Text(verbatim: ask.access).lineLimit(2)
                    Text(verbatim: ask.work).font(.subheadline).lineLimit(2)
                    if !ask.command.isEmpty {
                        Text(verbatim: ask.commandLine).font(.footnote.monospaced()).foregroundStyle(.secondary).lineLimit(1)
                    }
                } else {
                    Text(verbatim: entry.past.title).lineLimit(2)
                }
                Text("\(entry.past.ending) · \(entry.gateways[0])").font(.footnote).foregroundStyle(.secondary)
            }
            Spacer()
            Text(entry.past.date.formatted(date: .omitted, time: .shortened)).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct PastView: View {
    let entry: PastEntry

    var body: some View {
        Form {
            Section {
                Label(entry.past.ending, systemImage: entry.past.icon).foregroundStyle(entry.past.color)
                if let asked = entry.past.asked {
                    LabeledContent("Asked", value: time(Date(timeIntervalSince1970: TimeInterval(asked))))
                }
                LabeledContent("Ended", value: time(entry.past.date))
                LabeledContent(entry.gateways.count == 1 ? "Computer" : "Computers", value: entry.gateways.joined(separator: ", "))
            }
            Section(entry.past.ask == nil ? "\(entry.gateways[0]) says" : "What \(entry.past.ask!.program) asked") {
                if let ask = entry.past.ask {
                    VStack(alignment: .leading, spacing: 10) { AskCard(ask: ask) }
                } else if entry.past.isPolicy {
                    DiffText(lines: entry.past.text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init))
                } else {
                    Text(verbatim: entry.past.text)
                }
            }
            .textSelection(.enabled)
        }
        .formStyle(.grouped)
        .navigationTitle("Approval")
    }

    private func time(_ d: Date) -> String { d.formatted(date: .abbreviated, time: .standard) }
}

private extension Past {
    var ending: String {
        switch result {
        case .approved: by.map { "Approved by \($0)" } ?? "Approved"
        case .expired: "Nobody approved in time"
        case .cancelled: "Cancelled"
        case .unknown: outcome
        }
    }

    var icon: String {
        switch result {
        case .approved: "checkmark.circle.fill"
        case .expired: "clock.badge.xmark"
        case .cancelled: "xmark.circle"
        case .unknown: "questionmark.circle"
        }
    }

    var color: Color { result == .approved ? .green : .secondary }
}
