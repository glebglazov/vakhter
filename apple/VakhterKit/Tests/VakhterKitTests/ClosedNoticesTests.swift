import Testing
import VakhterKit

@Test func onlyTheNoticesOfClosedRequestsGo() {
    let shown: [(id: String, info: [AnyHashable: Any])] = [
        ("a", ["kind": "closed", "gateway": "mac", "request": "a"]),
        ("b", ["kind": "request", "gateway": "mac", "request": "b"]),
        ("c", ["kind": "closed", "gateway": "server", "request": "c"]),
        ("d", ["kind": "policy", "gateway": "mac"]),
        ("e", ["kind": 7]),
        ("f", [:]),
    ]
    #expect(closedNotices(shown) == ["a", "c"])
}
