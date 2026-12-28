/// The text of a change that the owner signs. The app writes it from the data,
/// so no computer chooses the words.
public enum ChangeText {
    public static func lines(from old: Roster?, to new: Roster) -> [String] {
        let before = (approvers: old?.approvers ?? [], gateways: old?.gateways ?? [])
        var out: [String] = []
        func renamed(_ g: Roster.Gateway, in list: [Roster.Gateway]) -> Roster.Gateway? {
            list.first { $0.key == g.key && $0.name != g.name }
        }
        /// The same device with another name. Another kind may do other things, so it is no rename.
        func renamed(_ a: Roster.Approver, in list: [Roster.Approver]) -> Roster.Approver? {
            list.first { $0.approve == a.approve && $0.read == a.read && $0.kind == a.kind && $0.name != a.name }
        }
        for g in before.gateways where !new.gateways.contains(g) {
            if let now = renamed(g, in: new.gateways) {
                out.append("The computer “\(g.name)” is “\(now.name)” now, with the same key.")
                continue
            }
            out.append(new.gateways.contains { $0.name == g.name }
                ? "The computer “\(g.name)” gets another key."
                : "Take the computer “\(g.name)” off. It gets no more approvals.")
        }
        for a in before.approvers where !new.approvers.contains(a) {
            if let now = renamed(a, in: new.approvers) {
                out.append("“\(a.name)” is “\(now.name)” now. It is the same device.")
                continue
            }
            out.append(new.approvers.contains { $0.name == a.name && renamed($0, in: before.approvers) == nil }
                ? "“\(a.name)” gets other keys: it is another device now."
                : "Take “\(a.name)” off. It can approve nothing after this.")
        }
        for g in new.gateways where !before.gateways.contains(where: { $0.name == g.name }) && renamed(g, in: before.gateways) == nil {
            out.append("Add the computer “\(g.name)”.")
        }
        for a in new.approvers where !before.approvers.contains(where: { $0.name == a.name }) && renamed(a, in: before.approvers) == nil {
            out.append(a.kind == .phone
                ? "Add “\(a.name)”, an iPhone or iPad. It can approve requests and the policy, and change this list."
                : "Add “\(a.name)”, a Mac. It can approve requests and the policy.")
        }
        return out
    }
}
