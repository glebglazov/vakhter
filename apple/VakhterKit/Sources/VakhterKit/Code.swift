/// Any QR code of vakhter. Its first word says what it adds, so the owner scans
/// it and does not choose the kind first.
public enum Code: Equatable, Sendable {
    case computer(Invite) // of `sudo vakhter setup`
    case device(AppInvite) // of a new iPhone or iPad
    case mac(MacInvite) // of a new Mac app
    case back(ScanBack) // for a new iPhone or iPad, from the first one

    public init(_ text: String) throws {
        let word = text.prefix { $0 != " " }
        switch word {
        case "VAKHTER-GATEWAY/1": self = .computer(try Invite(code: text))
        case "VAKHTER-APP/1": self = .device(try AppInvite(code: text))
        case "VAKHTER-MAC/1": self = .mac(try MacInvite(code: text))
        case "VAKHTER-ROSTER/1": self = .back(try ScanBack(code: text))
        case _ where word.hasPrefix("VAKHTER-"): throw Failure("This code is from a newer vakhter. Install this app again first.")
        default: throw Failure("This is not a code of vakhter.")
        }
    }
}
