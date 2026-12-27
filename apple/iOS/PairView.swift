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
                    NavigationLink { AddView() } label: { Label("Pair a computer", systemImage: "desktopcomputer") }
                }
                Section("You have the app on another iPhone or iPad") {
                    NavigationLink { JoinView() } label: { Label("Join your other device", systemImage: "ipad.and.iphone") }
                }
            }
            .navigationTitle("vakhter")
        }
    }
}

/// Adds a computer, a device or a Mac app. The code says which one it is.
struct AddView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var code: Code?
    @State private var error: String?

    var body: some View {
        switch code {
        case .computer(let invite): PairView(invite: invite)
        case .device(let invite): AddDeviceView(invite: invite)
        case .mac(let invite): AddMacView(invite: invite)
        case .back, nil: scan
        }
    }

    private var scan: some View {
        Form {
            if model.book == nil {
                Section {
                    Text("On the computer, run this and scan the code that it shows:")
                    Text("sudo vakhter setup").font(.body.monospaced()).textSelection(.enabled)
                } footer: {
                    Text("If it has passkeys already, run “sudo vakhter reset” there.")
                }
            } else {
                Section {
                    LabeledContent("A computer") { Text("sudo vakhter setup").font(.footnote.monospaced()).textSelection(.enabled) }
                    LabeledContent("An iPhone or iPad", value: "“Join your other device”")
                    LabeledContent("A Mac app", value: "The window of the app")
                } header: {
                    Text("Scan the code of what you add")
                } footer: {
                    Text("Look at the screen of that device itself, and not at a shared screen. If a computer has passkeys already, run “sudo vakhter reset” there.")
                }
            }
            ScanSection(take: take)
            if let error { Text(error).foregroundStyle(.red) }
            TypedCodeSection { code = .computer($0) }
        }
        .navigationTitle(model.book == nil ? "Pair a computer" : "Add")
        .toolbar {
            if model.book != nil {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    private func take(_ text: String) {
        do {
            let read = try Code(text)
            switch read {
            case .back: throw Failure("This code is for the new device. Scan it there.")
            case .device where model.book == nil, .mac where model.book == nil: throw Failure("This device has no list yet. Pair a computer first, or choose “Join your other device”.")
            default: (code, error) = (read, nil)
            }
        } catch { self.error = error.localizedDescription }
    }
}

/// The code of a computer, for a device with no camera.
private struct TypedCodeSection: View {
    let take: (Invite) -> Void
    @State private var host = ""
    @State private var typed = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Section {
            TextField("Computer", text: $host).keyboardType(.URL)
            TextField("Code, 26 letters and digits", text: $typed)
            Button("Next") {
                (busy, error) = (true, nil)
                Task {
                    do { take(try await Invite(host: Host(host), typed: typed)) } catch is Refused {
                        error = "The computer shows no code now. Run “sudo vakhter setup” there."
                    } catch { self.error = error.localizedDescription }
                    busy = false
                }
            }
            .disabled(host.isEmpty || typed.isEmpty || busy)
        } header: {
            Text("A computer, with no camera")
        } footer: {
            if let error { Text(error).foregroundStyle(.red) }
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .font(.body.monospaced())
    }
}

/// Puts a gateway on the roster. The home screen then shows the digits.
struct PairView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let invite: Invite
    @State private var name = UIDevice.current.model

    var body: some View {
        Form {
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
        .navigationTitle("Pair a computer")
        .toolbar {
            if model.book != nil {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }
}
