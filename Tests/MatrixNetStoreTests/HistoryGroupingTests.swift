import Foundation
import Testing
@testable import MatrixNetStore

@Suite("HistoryGrouping")
struct HistoryGroupingTests {
    private func record(
        _ app: String,
        _ host: String,
        bytesIn: Int = 0,
        bytesOut: Int = 0,
        lastSeen: TimeInterval = 1000
    ) -> ConnectionHistoryRecord {
        ConnectionHistoryRecord(
            appName: app,
            remoteHost: host,
            proto: "TCP",
            firstSeen: Date(timeIntervalSince1970: 0),
            lastSeen: Date(timeIntervalSince1970: lastSeen),
            bytesIn: bytesIn,
            bytesOut: bytesOut
        )
    }

    @Test("groups by app, biggest total first, with distinct hosts and latest sighting")
    func groupsByApp() {
        let groups = HistoryGrouping.byApp([
            record("Safari", "apple.com", bytesIn: 100, bytesOut: 10, lastSeen: 1000),
            record("Safari", "apple.com", bytesIn: 50, lastSeen: 3000),
            record("Safari", "icloud.com", bytesOut: 40, lastSeen: 2000),
            record("curl", "example.com", bytesIn: 500, lastSeen: 500)
        ])
        #expect(groups.map(\.appName) == ["curl", "Safari"])
        let safari = groups[1]
        #expect(safari.bytesIn == 150)
        #expect(safari.bytesOut == 50)
        #expect(safari.totalBytes == 200)
        #expect(safari.hostCount == 2)
        #expect(safari.lastSeen == Date(timeIntervalSince1970: 3000))
    }

    @Test("equal totals tie-break alphabetically")
    func tieBreak() {
        let groups = HistoryGrouping.byApp([
            record("b-app", "x.com", bytesIn: 10),
            record("a-app", "y.com", bytesIn: 10)
        ])
        #expect(groups.map(\.appName) == ["a-app", "b-app"])
    }
}
