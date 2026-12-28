import Foundation
import Testing
@testable import VakhterKit

private func past(_ id: String, _ ended: Int64, asked: Int64? = nil, _ outcome: String = "approved") -> Past {
    Past(id: id, kind: "policy", text: "Policy version 2\n\n+x", ask: nil, asked: asked, ended: ended, outcome: outcome, by: "iphone")
}

@Test func oneVersionIsOneEntry() {
    let all = PastEntry.join([
        // The clock of the server is behind, but the laptop asked.
        "server": [past("v2", 90), past("a", 50)],
        "laptop": [past("v2", 100, asked: 95), past("b", 200)],
        "mac": [past("v2", 97)],
    ])
    #expect(all.map(\.id) == ["b", "v2", "a"])
    #expect(all[1].gateways == ["laptop", "server", "mac"])
    #expect(all[1].past.ended == 100 && all[1].past.title == "Policy version 2")
    #expect(PastEntry.join([:]).isEmpty)
}

@Test func aNewOutcomeDoesNotStopTheApp() throws {
    let json = #"[{"id":"x","kind":"other","text":"","ended":5,"outcome":"refused"}]"#
    let p = try JSONDecoder().decode([Past].self, from: Data(json.utf8))[0]
    #expect(p.result == .unknown && p.title == "" && p.by == nil)
}
