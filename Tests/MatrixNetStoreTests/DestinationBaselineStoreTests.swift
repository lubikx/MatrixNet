import Foundation
import Testing
@testable import MatrixNetStore

@MainActor
@Suite("DestinationBaselineStore")
struct DestinationBaselineStoreTests {
    @Test("records dedupe by app+country and load aggregates per app")
    func recordsAndLoads() throws {
        let store = try DestinationBaselineStore.inMemory()
        try store.record(app: "A", country: "US", at: Date(timeIntervalSince1970: 10))
        try store.record(app: "A", country: "US", at: Date(timeIntervalSince1970: 20)) // duplicate ignored
        try store.record(app: "A", country: "DE", at: Date(timeIntervalSince1970: 30))
        try store.record(app: "B", country: "JP", at: Date(timeIntervalSince1970: 40))

        let baseline = try store.load()
        #expect(baseline["A"]?.countries == ["US", "DE"])
        #expect(baseline["A"]?.firstSeen == Date(timeIntervalSince1970: 10)) // earliest wins
        #expect(baseline["B"]?.countries == ["JP"])
        #expect(baseline.count == 2)
    }

    @Test("stops inserting new rows at the record cap, keeping existing baseline intact")
    func capsRowCount() throws {
        let store = try DestinationBaselineStore.inMemory(maxRecords: 2)
        try store.record(app: "A", country: "US", at: Date(timeIntervalSince1970: 10))
        try store.record(app: "A", country: "DE", at: Date(timeIntervalSince1970: 20))
        try store.record(app: "B", country: "JP", at: Date(timeIntervalSince1970: 30)) // over cap — skipped
        try store.record(app: "A", country: "US", at: Date(timeIntervalSince1970: 40)) // dedup hit — fine

        let baseline = try store.load()
        #expect(baseline["A"]?.countries == ["US", "DE"])
        #expect(baseline["B"] == nil)
    }
}
