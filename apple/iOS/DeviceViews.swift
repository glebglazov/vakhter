import SwiftUI
import VakhterKit

/// On a device that is on the roster: adds another iPhone or iPad.
struct AddDeviceView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var invite: AppInvite?
    @State private var name = "iPad"
    @State private var back: ScanBack?
    @State private var error: String?

    var body: some View {
        Form {
            if let back {
                Section {
                    CodeImage(text: back.code)
                } footer: {
                    Text("Scan this code with the new device. Then it is ready.")
                }
            } else if let invite {
                Section("The name of the new device") { TextField("Name", text: $name) }
                switch Result(catching: { try model.proposal { $0.approvers.append(.init(name: name, kind: .phone, approve: invite.approve, read: invite.read)) } }) {
                case .success(let p):
                    ProposalView(proposal: p) { back = try await model.addDevice(p) }
                case .failure(let e):
                    Text(e.localizedDescription).foregroundStyle(.red)
                }
            } else {
                Section {
                    Text("On the new device, install the app and choose “Join your other device”. Then scan the code on its screen.")
                }
                ScanSection { text in
                    do { invite = try AppInvite(code: text) } catch { self.error = error.localizedDescription }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Add a device")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button(back == nil ? "Cancel" : "Done") { dismiss() } } }
    }
}

/// Adds the vakhter app of a Mac. That app gets the list from its own computer,
/// so there is no scan back.
struct AddMacView: View {
    @Environment(PhoneModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var invite: MacInvite?
    @State private var error: String?

    var body: some View {
        Form {
            if let invite {
                switch Result(catching: { try model.proposal(adding: invite) }) {
                case .success(let p):
                    ProposalView(proposal: p) {
                        try await model.addMac(invite, p)
                        dismiss()
                    }
                case .failure(let e):
                    Text(e.localizedDescription).foregroundStyle(.red)
                }
            } else {
                Section {
                    Text("Open the vakhter app on the Mac and scan the code in its window. Look at the screen of that Mac itself, and not at a shared screen.")
                }
                ScanSection { text in
                    do { invite = try MacInvite(code: text) } catch { self.error = error.localizedDescription }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
        }
        .navigationTitle("Add a Mac app")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
    }
}

/// On the new device: shows its keys, and scans what the other device shows back.
struct JoinView: View {
    @Environment(PhoneModel.self) private var model
    @State private var scanning = false
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        Form {
            if scanning {
                Section { Text("Now scan the code that your other device shows.") }
                if busy { ProgressView() } else { ScanSection(take: join) }
            } else {
                switch Result(catching: { try model.myKeys().publicKeys.code }) {
                case .success(let code):
                    Section {
                        CodeImage(text: code)
                    } footer: {
                        Text("On your other device, choose “Add an iPhone or iPad”, and scan this code with it.")
                    }
                    Button("My other device scanned it") { scanning = true }
                case .failure(let e):
                    Text(e.localizedDescription).foregroundStyle(.red)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .navigationTitle("Join")
    }

    private func join(_ text: String) {
        (busy, error) = (true, nil)
        Task {
            do { try await model.join(ScanBack(code: text)) } catch { self.error = error.localizedDescription }
            busy = false
        }
    }
}
