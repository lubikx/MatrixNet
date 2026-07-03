import Foundation
import Testing
@testable import MatrixNetStore

@Suite("FingerprintStore")
@MainActor
struct FingerprintStoreTests {
    @Test("repeated records de-duplicate and bump count + lastSeen")
    func upsert() throws {
        let store = try FingerprintStore.inMemory()
        let t0 = Date(timeIntervalSince1970: 100)
        let t1 = Date(timeIntervalSince1970: 200)
        try store.record(app: "Safari", ja4: "t13d_a_b", label: "Chrome / Chromium", transport: "tcp", at: t0)
        try store.record(app: "Safari", ja4: "t13d_a_b", label: "Chrome / Chromium", transport: "tcp", at: t1)
        let loaded = try store.load()
        #expect(loaded["Safari"]?.count == 1)
        let fingerprint = try #require(loaded["Safari"]?.first)
        #expect(fingerprint.count == 2)
        #expect(fingerprint.firstSeen == t0)
        #expect(fingerprint.lastSeen == t1)
    }

    @Test("different fingerprints for one app are stored separately")
    func distinct() throws {
        let store = try FingerprintStore.inMemory()
        let now = Date(timeIntervalSince1970: 0)
        try store.record(app: "Safari", ja4: "t13d_a_b", label: nil, transport: "tcp", at: now)
        try store.record(app: "Safari", ja4: "t13d_c_d", label: nil, transport: "tcp", at: now)
        #expect(try store.load()["Safari"]?.count == 2)
    }

    @Test("stops inserting new fingerprints at the record cap but still bumps existing ones")
    func capsRowCount() throws {
        let store = try FingerprintStore.inMemory(maxRecords: 2)
        try store.record(app: "A", ja4: "t13d1516h2_a", label: nil, transport: "tcp", at: Date(timeIntervalSince1970: 1))
        try store.record(app: "A", ja4: "t13d1516h2_b", label: nil, transport: "tcp", at: Date(timeIntervalSince1970: 2))
        try store.record(app: "B", ja4: "t13d1516h2_c", label: nil, transport: "tcp", at: Date(timeIntervalSince1970: 3)) // over cap
        try store.record(app: "A", ja4: "t13d1516h2_a", label: nil, transport: "tcp", at: Date(timeIntervalSince1970: 4)) // existing

        let byApp = try store.load()
        #expect(byApp["B"] == nil)
        #expect(byApp["A"]?.count == 2)
        let bumped = byApp["A"]?.first { $0.ja4 == "t13d1516h2_a" }
        #expect(bumped?.count == 2)
        #expect(bumped?.lastSeen == Date(timeIntervalSince1970: 4))
    }
}
