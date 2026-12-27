/// The text of a change that the owner signs. The app writes it from the data,
/// so no computer chooses the words.
public enum ChangeText {
    public static func lines(from old: Roster?, to new: Roster) -> [String] {
        let before = (approvers: old?.approvers ?? [], gateways: old?.gateways ?? [])
        var out: [String] = []
        func renamed(_ g: Roster.Gateway, in list: [Roster.Gateway]) -> Roster.Gateway? {
            list.first { $0.key == g.key && $0.name != g.name }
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
            out.append(new.approvers.contains { $0.name == a.name }
                ? "“\(a.name)” gets other keys: it is another device now."
                : "Take “\(a.name)” off. It can approve nothing after this.")
        }
        for g in new.gateways where !before.gateways.contains(where: { $0.name == g.name }) && renamed(g, in: before.gateways) == nil {
            out.append("Add the computer “\(g.name)”.")
        }
        for a in new.approvers where !before.approvers.contains(where: { $0.name == a.name }) {
            out.append(a.kind == .phone
                ? "Add “\(a.name)”, an iPhone or iPad. It can approve requests and the policy, and change this list."
                : "Add “\(a.name)”, a Mac. It can approve requests and the policy.")
        }
        return out
    }
}
