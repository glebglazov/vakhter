import Foundation

/// When a computer compares its secrets with their source. While they differ, each
/// compare counts there as a wrong code, and many of them warn of an attack. So only
/// an act of the owner asks for one, and never a timer.
public enum SecretsCompare: String, Encodable, Sendable {
    case no = ""
    case recent // the owner opened the list: an answer of the last minute will do
    case now // the owner pulled the list down
}

/// What a computer says of itself: the gateway state, as `vakhter status` gets it,
/// with the names of the secrets that are not loaded.
public struct ComputerState: Decodable, Sendable {
    struct Gateway: Decodable, Sendable {
        struct Program: Decodable, Sendable {
            let commit: String?
            let time: String?
            let modified: Bool?

            /// The commit, when it is one: a computer that somebody took over could send a sentence.
            var hash: String? { commit.flatMap { $0.wholeMatch(of: /[0-9a-f]{7,64}/) == nil ? nil : $0 } }
            var date: Date { time.flatMap(when) ?? .distantPast }
        }

        struct Upgrade: Decodable, Sendable {
            let release: UInt64?
            let outcome: String?
            let reason: String?
            let roster: UInt64
        }

        var name: String
        let program: Program
        let policy: UInt64
        let policyFiles: String?
        let policyLocal: Bool?
        let roster: UInt64
        let rosterHash: String?
        let caWaits: Bool?
        let rootsWait: Bool?
        let caLacks: Bool?
        var secretsFrom: String?
        var secretsSame: Bool?
        let compareWarnings: Int?
        let policyWaits: Bool?
        let stagedBroken: Bool?
        let requests: Int?
        let pageCertEnds: String?
        let upgrade: Upgrade?
        let release: UInt64? // the newest one that it has, installed or not

        enum CodingKeys: String, CodingKey {
            case name, program, policy, policyFiles = "policy_files", policyLocal = "policy_local", roster, rosterHash = "roster_hash"
            case caWaits = "ca_waits", rootsWait = "roots_wait", caLacks = "ca_lacks", secretsFrom = "secrets_from", secretsSame = "secrets_same"
            case compareWarnings = "compare_warnings", policyWaits = "policy_waits", pageCertEnds = "page_cert_ends", upgrade
            case stagedBroken = "staged_broken", requests, release
        }
    }

    struct NotLoaded: Decodable, Sendable { let secret, source: String }

    var state: Gateway
    let notLoaded: [NotLoaded]?

    enum CodingKeys: String, CodingKey { case state, notLoaded = "not_loaded" }

    /// This answer with the secrets compare of an older one, for an ask with no compare.
    /// After an ask with one, only the news that the secrets differ stays, until a
    /// compare works again: a source that is off does not make them the same.
    public func keepingCompare(of old: ComputerState?, asked: SecretsCompare = .no) -> ComputerState {
        if asked != .no, state.secretsSame != nil || old?.state.secretsSame != false || (state.secretsFrom ?? "").isEmpty { return self }
        var out = self
        (out.state.secretsFrom, out.state.secretsSame) = (old?.state.secretsFrom, old?.state.secretsSame)
        return out
    }
}

/// One part of a computer in its details. `mark` is how it is next to the others; nil: nobody knows now.
public struct ComputerFact: Hashable, Sendable {
    public let name, value: String
    public let mark: ComputerStatus.Kind?
}

extension ComputerState {
    /// What the computer runs and holds. `names` is each computer on the list: another
    /// name is not shown. `status` is nil for an old answer, which gets no marks.
    public func facts(names: [String], status: ComputerStatus?) -> [ComputerFact] {
        func fact(_ part: Finding.Part, _ value: String) -> ComputerFact {
            ComputerFact(name: part.rawValue, value: value, mark: status.map { s in ComputerStatus(s.findings.filter { $0.part == part }).kind })
        }
        let day = state.program.time.flatMap(when).map { " of \($0.formatted(date: .abbreviated, time: .omitted))" } ?? ""
        let missing = notLoaded?.count ?? 0
        var secrets = missing == 0 ? "all loaded" : "\(missing) not loaded"
        if let from = state.secretsFrom, names.contains(from) {
            let compare = switch state.secretsSame { case true?: ", the same as on \(from)"; case false?: ", not the same as on \(from)"; case nil: ", not compared" }
            secrets += compare
        }
        let ends = state.pageCertEnds.flatMap(when).map { "until \($0.formatted(date: .abbreviated, time: .omitted))" }
        return [
            fact(.program, state.program.hash.map { $0.prefix(7) + day } ?? "not known"), fact(.list, "version \(state.roster)"), fact(.policy, "version \(state.policy)"),
            fact(.secrets, secrets), fact(.certificates, ends ?? "no end date"),
        ]
    }
}

private func when(_ text: String) -> Date? { try? Date(text, strategy: .iso8601) }

/// The words of a computer, in quotes that they cannot close. Only plain ASCII
/// stays, for other signs can look like a quote or change the line.
func said(_ words: String) -> String {
    "It says: “" + String(String.UnicodeScalarView(words.unicodeScalars.filter { (" "..."~").contains($0) && $0 != "\"" })) + "”"
}

/// A name or an address that can come from a computer, in quotes that it cannot close.
/// It keeps the letters of each language, for it can be the name of the owner's device.
func named(_ name: String) -> String {
    let kept = name.unicodeScalars.filter { c in
        switch c.properties.generalCategory {
        case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .otherLetter, .decimalNumber, .nonspacingMark, .spacingMark: true
        default: " -_.:/()'’".unicodeScalars.contains(c)
        }
    }
    return "“" + String(String.UnicodeScalarView(kept.prefix(100))) + "”"
}

/// One thing about a computer that is not as it must be.
public struct Finding: Hashable, Sendable {
    public let text: String
    /// It ends by itself. The others need the owner.
    public let settles: Bool
    /// What `text` tells the owner to run, to copy it.
    public var command: String?
    /// The line of the details that it is about. nil: none of them.
    public var part: Part?

    public enum Part: String, Sendable { case program = "Program", list = "List", policy = "Policy", secrets = "Secrets", certificates = "Certificates" }

    public func about(_ part: Part) -> Finding {
        var out = self
        out.part = part
        return out
    }

    public static func needs(_ text: String) -> Finding { Finding(text: text, settles: false) }
    /// Something can stop it on that computer with no word to this app, so it says what to do then.
    static func settling(_ text: String) -> Finding { Finding(text: text + " If this stays, run “vakhter doctor” there.", settles: true, command: "vakhter doctor") }

    /// The commands come from here and never from a computer: one that somebody took
    /// over could else tell the owner what to run. What it says itself is in quotes.
    static func says(_ text: String, _ why: String) -> Finding {
        needs("\(text) \(said(why))")
    }

    fileprivate static func run(_ command: String, _ place: String = "there", because text: String) -> Finding {
        Finding(text: "\(text) Run “\(command)” \(place).", settles: false, command: command)
    }
}

/// How one computer is, next to the others.
public struct ComputerStatus: Hashable, Sendable {
    public enum Kind: Sendable { case upToDate, needsYou, updating }

    public let findings: [Finding]

    public init(_ findings: [Finding]) { self.findings = findings }

    /// The findings in one line, for the list. nil: there is none.
    public var summary: String? {
        let needs = findings.filter { !$0.settles }, all = needs.isEmpty ? findings : needs
        guard all.count > 1 else { return all.first?.text }
        return needs.isEmpty ? "\(all.count) things are on their way." : "\(all.count) things need you."
    }

    public var kind: Kind { findings.isEmpty ? .upToDate : findings.allSatisfy(\.settles) ? .updating : .needsYou }

    /// What `vakhter status` checks, in its order and with the words of the apps: see
    /// compareGateways in cmd/vakhter. `all` is the computers that answer, `names` is each
    /// one on the list, and `roster` and `policy` are the versions that this app has.
    public static func compare(_ all: [ComputerState], names: [String], roster: UInt64 = 0, policy: UInt64 = 0, now: Date = .now) -> [ComputerStatus] {
        let newest = all.map(\.state.program).filter { !($0.modified ?? false) }.max { $0.date < $1.date }
        let policies = Versions(all.map { ($0.state.policy, $0.state.policyFiles) }, known: policy)
        let release = all.compactMap(\.state.release).max() ?? 0
        let rosters = Versions(all.map { ($0.state.roster, $0.state.rosterHash) }, known: roster)
        return all.map { c in
            ComputerStatus(
                program(c.state, newest: newest, newestRelease: release).map { $0.about(.program) } + versions(c.state, policies: policies, rosters: rosters)
                    + certificates(c.state).map { $0.about(.certificates) } + secrets(c, among: all, names: names).map { $0.about(.secrets) } + approvals(c.state, now: now) + upgrader(c.state))
        }
    }

    /// Computers with one version and other content are split: no version is the newer one.
    private struct Versions {
        let newest: UInt64
        let split: Bool

        init(_ all: [(version: UInt64, hash: String?)], known: UInt64) {
            let newest = max(known, all.map(\.version).max() ?? 0)
            self.newest = newest
            split = Set(all.filter { $0.version == newest }.compactMap(\.hash)).count > 1
        }
    }

    private static func program(_ g: ComputerState.Gateway, newest: ComputerState.Gateway.Program?, newestRelease: UInt64) -> [Finding] {
        let p = g.program, release = g.release ?? 0, isOld = newest.map { p.commit != $0.commit } ?? false
        guard let commit = p.hash else { return [.needs("Its program does not say its version, so nobody can tell its age.")] }
        if p.modified ?? false { return [.needs("It runs a program with changes that are in no commit.")] }
        // An old program does not tell its release. And with no upgrader, an old program stays.
        let tells = release > 0 || p.date >= newest?.date ?? .distantPast, installed = g.upgrade.map { $0.release ?? 0 }
        if tells, installed ?? release < newestRelease, installed != nil || !isOld { return [.settling("Release \(newestRelease) is on its way.")] }
        guard let newest, commit != newest.commit else { return [] }
        if p.date == newest.date { return [.run("vakhter up", "on a Mac", because: "It runs another program than the other computers.")] }
        if g.upgrade == nil, release > 0 { return [.run("sudo vakhter setup", because: "It cannot install release \(release) by itself.")] }
        return [.run("vakhter up", "on a Mac", because: "Its vakhter is old.")]
    }

    private static func versions(_ g: ComputerState.Gateway, policies: Versions, rosters: Versions) -> [Finding] {
        var out: [Finding] = []
        if g.policy < policies.newest {
            out.append(.settling("Policy version \(policies.newest) is on its way. It runs version \(g.policy).").about(.policy))
        } else if policies.split {
            out.append(.needs("Another computer has other policy files with the same version. Repair the policy in this app.").about(.policy))
        }
        if g.policyLocal ?? false { out.append(.needs("Some policy changes run only there. Stage the files for each computer, and approve them.").about(.policy)) }
        if g.roster < rosters.newest {
            out.append(.settling("Version \(rosters.newest) of your list is on its way. It has version \(g.roster).").about(.list))
        } else if rosters.split {
            out.append(.needs("Another computer has another list with the same version. Repair the list on your iPhone or iPad.").about(.list))
        }
        return out
    }

    private static func certificates(_ g: ComputerState.Gateway) -> [Finding] {
        var out: [Finding] = []
        if g.caWaits ?? false { out.append(.run("vakhter ca trust", because: "Calls to new hosts fail, because a new gateway CA waits.")) }
        if g.rootsWait ?? false { out.append(.run("vakhter ca trust", because: "The certificate of an iPhone or iPad waits.")) }
        if g.caLacks ?? false { out.append(.needs("Calls to new hosts fail until you sign its certificate on an iPhone or iPad.")) }
        return out
    }

    /// A name as the policy allows it. Another one could be a sentence for the owner.
    private static func plain(_ name: String) -> String {
        name.wholeMatch(of: /[A-Za-z0-9._\/-]+/) == nil ? "a name that is not valid" : name
    }

    private static func secrets(_ c: ComputerState, among all: [ComputerState], names: [String]) -> [Finding] {
        var out: [Finding] = [], g = c.state
        if let missing = c.notLoaded, !missing.isEmpty {
            let names = Dictionary(grouping: missing, by: { plain($0.source) }).sorted { $0.key < $1.key }
                .map { "\($1.map { plain($0.secret) }.sorted().joined(separator: ", ")) (from \($0))" }.joined(separator: "; ")
            out.append(.run("vakhter doctor", because: (missing.count == 1 ? "1 secret is" : "\(missing.count) secrets are") + " not loaded: \(names)."))
        }
        // The owner reads the name in a command, so it must be one of their computers.
        if g.secretsSame == false, let from = g.secretsFrom, names.contains(from) {
            // Two lead gateways compare with each other, and neither must send the owner to the other one.
            let both = all.contains { $0.state.name == from && $0.state.secretsFrom == g.name && $0.state.secretsSame == false }
            out.append(.run("vakhter secrets load --refresh && vakhter secrets sync", "on \(both ? "one of the two" : from)",
                            because: "Its secrets are not the same as on \(from)."))
        }
        if (g.compareWarnings ?? 0) > 0 { out.append(.run("vakhter status", because: "Somebody may be guessing secrets there.")) }
        return out
    }

    private static func approvals(_ g: ComputerState.Gateway, now: Date) -> [Finding] {
        var out: [Finding] = []
        if g.stagedBroken ?? false { out.append(.run("vakhter policy stage", because: "A policy change was staged there, and its vakhter cannot read it.").about(.policy)) }
        if g.policyWaits ?? false { out.append(.run("vakhter policy approve", because: "A policy change waits for your approval.").about(.policy)) }
        if let n = g.requests, n > 0 { out.append(.needs(n == 1 ? "1 request waits for your approval." : "\(n) requests wait for your approval.")) }
        let day: TimeInterval = 24 * 3600
        if let left = g.pageCertEnds.flatMap(when)?.timeIntervalSince(now), left < 14 * day {
            let days = Int(left / day)
            out.append(.run("sudo vakhter doctor --fix", because: "Its approval certificate " + (left <= 0 ? "ended." : days == 1 ? "ends in 1 day." : "ends in \(days) days.")).about(.certificates))
        }
        return out
    }

    private static func upgrader(_ g: ComputerState.Gateway) -> [Finding] {
        guard let u = g.upgrade else { return [] }
        var out: [Finding] = []
        let n = u.release ?? 0, why = u.reason ?? ""
        switch u.outcome {
        case "went-back": out.append(.says("Release \(n) did not start, so the old version runs again.", why).about(.program))
        case "refused": out.append(.says("Release \(n) is not installed.", why).about(.program))
        case "installed" where !why.isEmpty: out.append(.says("Release \(n) runs, but a part of it failed.", why).about(.program))
        default: break // a newer vakhter can have another end
        }
        if u.roster < g.roster { out.append(Finding(text: "Its upgrader does not have the newest list yet. If this stays, run “sudo vakhter setup” there.", settles: true, command: "sudo vakhter setup").about(.list)) }
        return out
    }
}
