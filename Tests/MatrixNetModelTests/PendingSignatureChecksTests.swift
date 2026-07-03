import Foundation
import Testing
@testable import MatrixNetModel

@Suite("PendingSignatureChecks")
struct PendingSignatureChecksTests {
    private let epoch = Date(timeIntervalSince1970: 0)
    private func at(_ seconds: TimeInterval) -> Date {
        epoch.addingTimeInterval(seconds)
    }

    @Test("a recorded app is listed while within the TTL")
    func recordAndList() {
        var pending = PendingSignatureChecks(ttl: 30)
        pending.record(key: "/bin/tool", app: "tool", now: at(0))
        let entries = pending.entries(now: at(10))
        #expect(entries == [PendingSignatureChecks.Entry(key: "/bin/tool", app: "tool")])
    }

    @Test("an entry past the TTL is pruned")
    func expiry() {
        var pending = PendingSignatureChecks(ttl: 30)
        pending.record(key: "/bin/tool", app: "tool", now: at(0))
        #expect(pending.entries(now: at(31)).isEmpty)
    }

    @Test("resolve removes the entry and returns its app")
    func resolve() {
        var pending = PendingSignatureChecks(ttl: 30)
        pending.record(key: "/bin/tool", app: "tool", now: at(0))
        #expect(pending.resolve(key: "/bin/tool") == "tool")
        #expect(pending.entries(now: at(1)).isEmpty)
    }

    @Test("resolving an unknown key returns nil")
    func resolveUnknown() {
        var pending = PendingSignatureChecks(ttl: 30)
        #expect(pending.resolve(key: "/bin/ghost") == nil)
    }

    @Test("re-recording does not restart the TTL clock")
    func rerecordKeepsFirstTimestamp() {
        var pending = PendingSignatureChecks(ttl: 30)
        pending.record(key: "/bin/tool", app: "tool", now: at(0))
        // The connection stays active, re-recording every tick — the entry
        // still expires 30 s after the FIRST sighting, not the last.
        pending.record(key: "/bin/tool", app: "tool", now: at(29))
        #expect(pending.entries(now: at(31)).isEmpty)
    }

    @Test("tracks distinct keys independently")
    func distinctKeys() {
        var pending = PendingSignatureChecks(ttl: 30)
        pending.record(key: "/bin/a", app: "a", now: at(0))
        pending.record(key: "/bin/b", app: "b", now: at(20))
        let live = pending.entries(now: at(35))
        #expect(live == [PendingSignatureChecks.Entry(key: "/bin/b", app: "b")])
    }
}
