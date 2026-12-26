import SwiftUI
import VakhterKit

/// The first screen of a device that is on no roster.
struct WelcomeView: View {
    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text("Approve what your agents ask, with one touch in your own app.")
                }
                Section("Your first device") {
                    NavigationLink { PairView() } label: { Label("Pair a computer", systemImage: "desktopcomputer") }
                }
                Section("You have the app on another iPhone or iPad") {
                    NavigationLink { JoinView() } label: { Label("Join your other device", systemImage: "ipad.and.iphone") }
                }
            }
            .navigationTitle("vakhter")
        }
    }
}

/// Puts a gateway on the roster: the code, then the change. The home screen shows
/// the digits.
struct PairView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var invite: Invite?
    @State private var error: String?
    @State private var name = UIDevice.current.model
    @State private var host = ""
    @State private var typed = ""
    @State private var busy = false

    var body: some View {
        Form {
            if let invite {
                review(invite)
            } else {
                code
            }
        }
        .navigationTitle("Pair a computer")
        .toolbar {
            if model.book != nil {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    @ViewBuilder private var code: some View {
        Section {
            Text("On the computer, run this and look at the code:")
            Text("sudo vakhter pair").font(.body.monospaced()).textSelection(.enabled)
        }
        if Scanner.works {
            Section {
                Scanner { text in take { try Invite(code: text) } }.frame(height: 320).listRowInsets(EdgeInsets())
            }
        }
        Section("With no camera") {
            TextField("Computer", text: $host).keyboardType(.URL)
            TextField("Code, 26 letters and digits", text: $typed)
            Button("Next") {
                busy = true
                Task {
                    do { invite = try await Invite(host: Host(host), typed: typed) } catch is Refused {
                        error = "The computer shows no code now. Run “sudo vakhter pair” there."
                    } catch { self.error = error.localizedDescription }
                    busy = false
                }
            }
            .disabled(host.isEmpty || typed.isEmpty || busy)
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .font(.body.monospaced())
        if let error { Text(error).foregroundStyle(.red) }
    }

    @ViewBuilder private func review(_ invite: Invite) -> some View {
        if model.book == nil {
            Section("The name of this device") { TextField("Name", text: $name) }
        }
        switch Result(catching: { try model.proposal(pairing: invite, myName: name) }) {
        case .success(let p):
            ProposalView(proposal: p) {
                try await model.pair(invite, p)
                dismiss()
            }
        case .failure(let e):
            Text(e.localizedDescription).foregroundStyle(.red)
        }
    }

    private func take(_ read: () throws -> Invite) {
        do { invite = try read() } catch { self.error = error.localizedDescription }
    }
}
